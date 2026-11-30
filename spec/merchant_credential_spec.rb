# frozen_string_literal: true

require 'spec_helper'

RSpec.describe PaymentCredentials::MerchantCredential do
  let(:secrets) do
    {
      api_key: 'sk-live-AAAA1111secret',
      signing_secret: 'sign-secret-XYZ',
      webhook_secret: 'wh-secret-999'
    }
  end
  let(:credential) { PaymentCredentials.build_credential(**secrets) }

  def expect_no_secret_leak(text)
    secrets.each_value do |secret|
      expect(text).not_to include(secret), "secret #{secret.inspect} leaked in: #{text}"
    end
  end

  describe '检视输出路径' do
    it 'inspect 只显示安全字段和敏感字段的脱敏标记' do
      output = credential.inspect
      expect(output).to include('merchant_id="M10086"')
      expect(output).to include('channel="wechatpay"')
      expect(output).to include('api_key=[REDACTED] fp:')
      expect(output).to include('signing_secret=[REDACTED] fp:')
      expect_no_secret_leak(output)
    end

    it 'to_s 与字符串插值走脱敏路径' do
      expect_no_secret_leak(credential.to_s)
      expect_no_secret_leak("prefix #{credential} suffix")
      expect(credential.to_s).to eq(credential.inspect)
    end

    it 'p / PP.pp 的 pretty_print 路径独立脱敏' do
      io = StringIO.new
      PP.pp(credential, io)
      expect_no_secret_leak(io.string)
      expect(io.string).to include('merchant_id')
      expect(io.string).to include('[REDACTED]')
    end

    it '嵌套在 Array/Hash 里时脱敏不脱落' do
      container = { credential: [credential], marker: 'ok' }
      text = container.inspect
      expect_no_secret_leak(text)
      expect(text).to include('[REDACTED]')
    end

    it '所有输出路径汇总扫描均无明文密钥' do
      expect_no_secret_leak(PaymentCredentials.all_output_text(credential))
    end
  end

  describe 'NoMethodError 消息收口(事故原始路径)' do
    it '凭据对象上调不存在的方法,错误消息不包含任何密钥' do
      error = begin
        credential.non_existent_rpc_method
      rescue NoMethodError => e
        e
      end
      expect(error).to be_a(NoMethodError)
      expect_no_secret_leak(error.message)
      expect(error.message).to include('non_existent_rpc_method')
      expect(error.message).to include(credential.class.name)
    end

    it 'SensitiveString 上调不存在的方法,错误消息同样不含明文' do
      error = begin
        credential.api_key.totally_missing
      rescue NoMethodError => e
        e
      end
      expect_no_secret_leak(error.message)
      expect(error.message).to include('SensitiveString')
      expect(error.message).to include('[REDACTED]')
    end
  end

  describe '序列化路径' do
    it 'JSON/as_json 输出脱敏,安全字段保持原值' do
      json = JSON.parse(credential.to_json)
      expect(json['merchant_id']).to eq('M10086')
      expect(json['channel']).to eq('wechatpay')
      expect(json['api_key']).to match(/\[REDACTED\] fp:/)
      expect_no_secret_leak(JSON.generate(json))
    end

    it 'Marshal 被拒绝(C 层无法做白名单,失败关闭)' do
      expect { Marshal.dump(credential) }.to raise_error(TypeError, /Marshal/)
    end

    it 'YAML 被拒绝' do
      expect { YAML.dump(credential) }.to raise_error(TypeError, /YAML/)
    end

    it 'export_safe/dump_safe 是唯一显式导出通道且不含明文' do
      exported = credential.export_safe
      expect(exported['merchant_id']).to eq('M10086')
      expect(exported['api_key']).to match(/\[REDACTED\] fp:/)
      expect_no_secret_leak(credential.dump_safe)
    end

    it 'import_safe 只还原安全字段,敏感字段留空待受控注入' do
      restored = described_class.import_safe(credential.export_safe)
      expect(restored.merchant_id).to eq('M10086')
      expect(restored.api_key).to be_nil
    end
  end

  describe '反射收口' do
    it 'instance_variables 不暴露敏感 ivar 名字' do
      names = credential.instance_variables
      expect(names).to include(:@merchant_id)
      expect(names).not_to include(:@api_key)
      expect(names).not_to include(:@signing_secret)
    end

    it 'instance_variable_get 拒绝读取敏感 ivar' do
      expect { credential.instance_variable_get(:@api_key) }
        .to raise_error(NameError, /sensitive/)
    end

    it 'instance_variable_set 拒绝写入敏感 ivar' do
      expect { credential.instance_variable_set(:@api_key, 'x') }
        .to raise_error(NameError, /sensitive/)
    end

    it '普通安全 ivar 的反射照常可用,排查不受影响' do
      expect(credential.instance_variable_get(:@merchant_id)).to eq('M10086')
    end
  end

  describe '不可变性与密钥使用' do
    it '构造后冻结,任何写入都被拒绝' do
      expect(credential).to be_frozen
      expect { credential.instance_variable_set(:@channel, 'alipay') }
        .to raise_error(FrozenError)
    end

    it '签名与验签在方法栈内使用明文,结果正确且明文不外泄' do
      payload = 'order=123&amount=100'
      signature = credential.sign(payload)
      expected = OpenSSL::HMAC.hexdigest(
        OpenSSL::Digest.new('SHA256'), secrets[:signing_secret], payload
      )
      expect(signature).to eq(expected)

      webhook_sig = OpenSSL::HMAC.hexdigest(
        OpenSSL::Digest.new('SHA256'), secrets[:webhook_secret], payload
      )
      expect(credential.verify_webhook_signature(payload, webhook_sig)).to be(true)
      expect(credential.verify_webhook_signature(payload, '0' * 64)).to be(false)
      expect(credential.verify_webhook_signature(payload, 'short')).to be(false)
    end

    it 'rotate 返回新对象并提升版本,旧对象不变' do
      rotated = credential.rotate(api_key: 'sk-live-NEW')
      expect(rotated).to be_frozen
      expect(rotated).not_to equal(credential)
      expect(rotated.key_version).to eq(4)
      expect(credential.key_version).to eq(3)
      expect(rotated.inspect).not_to include('sk-live-NEW')
    end
  end

  describe '指纹' do
    it '同一密钥指纹稳定,不同密钥指纹不同' do
      other = PaymentCredentials.build_credential(**secrets)
      different = PaymentCredentials.build_credential(**secrets.merge(api_key: 'sk-live-OTHER'))
      fp_a = credential.inspect[/api_key=(\[REDACTED\] fp:\w+)/, 1]
      fp_b = other.inspect[/api_key=(\[REDACTED\] fp:\w+)/, 1]
      fp_c = different.inspect[/api_key=(\[REDACTED\] fp:\w+)/, 1]
      expect(fp_a).not_to be_nil
      expect(fp_a).to eq(fp_b)
      expect(fp_a).not_to eq(fp_c)
    end
  end
end
