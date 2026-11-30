# frozen_string_literal: true

require 'spec_helper'

RSpec.describe '继承、白名单与兜底行为' do
  # 子类新增一个已声明的敏感字段和一个"忘记声明"的字段,
  # 验证白名单制的默认安全性。
  let(:subclass) do
    Class.new(PaymentCredentials::MerchantCredential) do
      sensitive_field :rotation_token
      safe_field :region

      def initialize(rotation_token:, region:, **kwargs)
        @rotation_token = wrap_secret(rotation_token)
        @region = region
        @undeclared_secret = kwargs.delete(:undeclared) || 'undeclared-plaintext-0001'
        super(**kwargs)
      end
    end
  end

  let(:base_secrets) do
    {
      merchant_id: 'M200', channel: 'alipay', environment: 'staging', key_version: 1,
      api_key: 'sk-sub-AAAA', signing_secret: 'sub-sign-1', webhook_secret: 'sub-wh-1'
    }
  end

  let(:child) do
    subclass.new(rotation_token: 'rot-token-secret-555', region: 'cn-hangzhou', **base_secrets)
  end

  describe '子类字段继承' do
    it '父类的安全/敏感字段声明被继承' do
      expect(subclass.safe_fields).to include(:merchant_id, :channel, :region)
      expect(subclass.sensitive_fields).to include(:api_key, :signing_secret, :rotation_token)
    end

    it '子类新增敏感字段在所有输出路径脱敏' do
      text = PaymentCredentials.all_output_text(child)
      expect(text).not_to include('rot-token-secret-555')
      expect(text).to include('rotation_token=[REDACTED]')
      expect(text).to include('region="cn-hangzhou"')
    end

    it '父类密钥在子类对象上同样不泄露' do
      text = PaymentCredentials.all_output_text(child)
      expect(text).not_to include('sk-sub-AAAA')
      expect(text).not_to include('sub-sign-1')
    end

    it '子类敏感 ivar 同样对反射隐藏' do
      expect(child.instance_variables).not_to include(:@rotation_token)
      expect { child.instance_variable_get(:@rotation_token) }.to raise_error(NameError)
    end

    it '未声明的 ivar 默认不进 inspect(白名单制默认安全)' do
      # @undeclared_secret 没有 safe_field 也没有 sensitive_field:
      # inspect 只渲染声明过的字段,它天然不会出现
      expect(child.inspect).not_to include('undeclared-plaintext-0001')
      expect(child.inspect).not_to include('undeclared_secret')
    end

    it '未声明 ivar 仍可被反射看到 —— 用测试固化这个取舍并文档化' do
      # 取舍:反射层只隐藏"声明过的敏感字段",未声明 ivar 不主动隐藏名字,
      # 因为无法判断其敏感性;但它的值不会出现在任何检视/序列化输出中。
      # 代码评审应要求所有密钥必须走 sensitive_field 声明。
      expect(child.instance_variables).to include(:@undeclared_secret)
    end
  end

  describe 'Redactable.redact 递归兜底' do
    it 'Array/Hash/凭据/SensitiveString 混合结构递归脱敏' do
      mixed = {
        cred: PaymentCredentials.build_credential,
        list: [PaymentCredentials.build_credential.api_key, 'normal-string'],
        plain: 42
      }
      result = PaymentCredentials::Redactable.redact(mixed)
      text = result.inspect
      expect(text).not_to include('sk-live-AAAA1111secret')
      expect(text).to include('[REDACTED]')
      expect(result[:list].last).to eq('normal-string')
      expect(result[:plain]).to eq(42)
    end
  end

  describe '全局盐与类级盐' do
    it '声明了类级盐的类,指纹不受全局盐变化影响' do
      cred = PaymentCredentials.build_credential
      fp_before = cred.inspect[/fp:(\w+)/, 1]

      original = PaymentCredentials::Redactable.salt
      begin
        PaymentCredentials::Redactable.salt = 'changed-global-salt'
        expect(cred.inspect[/fp:(\w+)/, 1]).to eq(fp_before)
      ensure
        PaymentCredentials::Redactable.salt = original
      end
    end

    it '未声明类级盐的对象,指纹跟随全局盐' do
      anon_class = Class.new do
        include PaymentCredentials::Redactable
        sensitive_field :token
        def initialize(token)
          @token = PaymentCredentials::SensitiveString.new(token)
        end
      end
      anon = anon_class.new('same-secret-value')
      fp_a = anon.inspect[/fp:(\w+)/, 1]

      original = PaymentCredentials::Redactable.salt
      begin
        PaymentCredentials::Redactable.salt = 'another-global-salt'
        fp_b = anon_class.new('same-secret-value').inspect[/fp:(\w+)/, 1]
        expect(fp_a).not_to eq(fp_b)
      ensure
        PaymentCredentials::Redactable.salt = original
      end
    end
  end

  describe '无名字类(匿名 Class)检视不崩溃' do
    it '匿名类对象也能正常脱敏检视' do
      anon = Class.new do
        include PaymentCredentials::Redactable
        safe_field :id
        sensitive_field :token
        def initialize(id, token)
          @id = id
          @token = PaymentCredentials::SensitiveString.new(token)
        end
      end.new('id-1', 'anon-secret-xyz')

      expect(anon.inspect).not_to include('anon-secret-xyz')
      expect(anon.inspect).to include('id="id-1"')
      expect(anon.inspect).to include('[REDACTED]')
    end
  end

  describe '敏感字段为 nil 的过渡态(密钥尚未注入)' do
    let(:partial) do
      Class.new do
        include PaymentCredentials::Redactable
        safe_field :mid
        sensitive_field :token
        def initialize
          @mid = 'M'
          @token = nil
        end
      end.new
    end

    it 'inspect 用 nil 字样区分"未注入"与"已脱敏"' do
      expect(partial.inspect).to include('token=nil')
    end

    it 'JSON 输出真正的 null,而不是字符串 "nil"' do
      expect(JSON.parse(partial.to_json)['token']).to be_nil
    end
  end

  describe '敏感对象误放进安全字段' do
    it 'SensitiveString 自身收口,误放也不泄露明文' do
      sloppy = Class.new do
        include PaymentCredentials::Redactable
        safe_field :token
        def initialize
          @token = PaymentCredentials::SensitiveString.new('misplaced-secret-123')
        end
      end.new
      expect(sloppy.inspect).not_to include('misplaced-secret-123')
      expect(sloppy.to_json).not_to include('misplaced-secret-123')
    end
  end
end
