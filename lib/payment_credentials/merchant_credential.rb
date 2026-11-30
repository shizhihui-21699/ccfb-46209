# frozen_string_literal: true

require 'openssl'
require 'time'

module PaymentCredentials
  # 商户凭据:对账服务里商户密钥的承载对象。
  #
  # 字段分两类声明:
  #   safe_field      —— 排查问题需要的非敏感字段,检视/JSON 中原样可见
  #   sensitive_field —— 密钥材料,任何隐式输出路径里只剩 [REDACTED]+指纹
  #
  # 构造后冻结,杜绝运行期被改写成裸字符串再泄漏的可能。
  class MerchantCredential
    include Redactable

    # ---- 非敏感:日志和监控里照常可见 ----
    safe_field :merchant_id
    safe_field :channel
    safe_field :environment
    safe_field :key_version
    safe_field :created_at

    # ---- 敏感:只显指纹,不显示值 ----
    sensitive_field :api_key
    sensitive_field :signing_secret
    sensitive_field :webhook_secret

    # 类级盐:本类指纹与全局默认盐隔离,密钥轮换后可随 key_version 更换。
    redaction_salt 'merchant-credential-v1'

    def initialize(merchant_id:, channel:, environment:, key_version:,
                   api_key:, signing_secret:, webhook_secret:, created_at: nil)
      @merchant_id    = merchant_id
      @channel        = channel
      @environment    = environment
      @key_version    = key_version
      @created_at     = created_at || Time.now.utc.iso8601

      # 密钥统一包成 SensitiveString:连"对密钥本身调错方法"这一条
      # NoMethodError 路径都不会把明文带进异常消息。
      @api_key        = wrap_secret(api_key)
      @signing_secret = wrap_secret(signing_secret)
      @webhook_secret = wrap_secret(webhook_secret)

      freeze
    end

    # 签名计算:唯一允许使用明文的地方,明文只在方法栈内短暂存在,
    # 不写入任何实例变量、不进入返回值。
    def sign(payload)
      OpenSSL::HMAC.hexdigest(
        OpenSSL::Digest.new('SHA256'),
        signing_secret.unwrap,
        payload.to_s
      )
    end

    def verify_webhook_signature(payload, signature)
      expected = OpenSSL::HMAC.hexdigest(
        OpenSSL::Digest.new('SHA256'),
        webhook_secret.unwrap,
        payload.to_s
      )
      secure_compare(expected, signature.to_s)
    end

    # 轮换密钥:返回新对象,旧对象因冻结不可变。
    def rotate(api_key: nil, signing_secret: nil, webhook_secret: nil, key_version: nil)
      self.class.new(
        merchant_id: merchant_id,
        channel: channel,
        environment: environment,
        key_version: key_version || self.key_version + 1,
        api_key: api_key || self.api_key,
        signing_secret: signing_secret || self.signing_secret,
        webhook_secret: webhook_secret || self.webhook_secret,
        created_at: Time.now.utc.iso8601
      )
    end

    private

    def wrap_secret(value)
      return value if value.is_a?(SensitiveString)
      SensitiveString.new(value.to_s, salt: self.class.instance_variable_get(:@redaction_salt))
    end

    # 恒定时间比较,避免计时侧信道。
    def secure_compare(a, b)
      return false unless a.bytesize == b.bytesize
      left = a.unpack('C*')
      right = b.unpack('C*')
      result = 0
      left.each_with_index { |byte, index| result |= byte ^ right[index] }
      result.zero?
    end
  end
end
