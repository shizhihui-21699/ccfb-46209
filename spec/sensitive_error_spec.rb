# frozen_string_literal: true

require 'spec_helper'

RSpec.describe PaymentCredentials::SensitiveError do
  let(:credential) { PaymentCredentials.build_credential }
  let(:api_secret) { 'sk-live-AAAA1111secret' }

  describe '异常消息脱敏' do
    it 'raise 时消息中夹带凭据对象,消息自动走脱敏检视' do
      error = PaymentCredentials::CredentialNotFound.new(
        "credential missing for #{credential}"
      )
      expect(error.message).not_to include(api_secret)
      expect(error.message).to include('[REDACTED]')
      expect(error.message).to include('M10086')
    end

    it '直接把凭据对象作为异常消息也不泄露' do
      error = PaymentCredentials::SignatureMismatch.new(credential)
      expect(error.message).not_to include(api_secret)
      expect(error.message).to include('[REDACTED]')
    end

    it 'full_message(监控平台常用入口)不含明文' do
      error = PaymentCredentials::SignatureMismatch.new("bad sig #{credential}")
      expect(error.full_message).not_to include(api_secret)
      expect(error.full_message).to include('SignatureMismatch')
    end

    it '异常 inspect 不展开实例变量' do
      error = PaymentCredentials::CredentialNotFound.new('boom', context: { c: credential })
      expect(error.inspect).not_to include(api_secret)
      expect(error.inspect).to include('CredentialNotFound')
    end

    it 'context 递归脱敏,嵌套 Array/Hash/凭据都覆盖' do
      error = PaymentCredentials::CredentialNotFound.new(
        'x', context: { items: [credential], nested: { k: credential } }
      )
      text = error.context.inspect
      expect(text).not_to include(api_secret)
      expect(text).to include('[REDACTED]')
    end

    it 'JSON 上报载荷脱敏' do
      error = PaymentCredentials::SignatureMismatch.new('m', context: { c: credential })
      payload = JSON.parse(error.to_json)
      expect(payload['error']).to eq('PaymentCredentials::SignatureMismatch')
      expect(error.to_json).not_to include(api_secret)
    end

    it 'Marshal/YAML 被拒绝' do
      error = PaymentCredentials::CredentialNotFound.new('m')
      expect { Marshal.dump(error) }.to raise_error(TypeError)
      expect { YAML.dump(error) }.to raise_error(TypeError)
    end

    it 'raise/rescue 全链路文本无明文' do
      raised = begin
        raise PaymentCredentials::SignatureMismatch, "sig fail: #{credential}"
      rescue PaymentCredentials::SignatureMismatch => e
        e
      end
      [raised.message, raised.full_message, raised.inspect, raised.to_json].each do |text|
        expect(text).not_to include(api_secret)
      end
    end
  end
end
