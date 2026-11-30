# frozen_string_literal: true

require 'spec_helper'

RSpec.describe PaymentCredentials::SensitiveString do
  let(:plaintext) { 'sk-live-AAAA1111secret' }
  let(:secret) { described_class.new(plaintext) }

  it '只接受 String' do
    expect { described_class.new(123) }.to raise_error(ArgumentError)
  end

  describe '所有隐式输出均脱敏' do
    it 'inspect / to_s / 插值 / pp / JSON 不含明文' do
      io = StringIO.new
      PP.pp(secret, io)
      [secret.inspect, secret.to_s, "#{secret}", io.string, secret.to_json].each do |text|
        expect(text).not_to include(plaintext)
        expect(text).to include('[REDACTED]')
      end
    end

    it '不实现 to_str,字符串拼接与隐式转换被拒绝' do
      expect(secret).not_to respond_to(:to_str)
      expect { 'x' + secret }.to raise_error(TypeError)
      expect { String(secret) }.not_to raise_error # String() 回退到 to_s,得到脱敏串
      expect(String(secret)).not_to include(plaintext)
    end

    it 'puts 走 to_s 脱敏路径' do
      io = StringIO.new
      io.puts(secret)
      expect(io.string).not_to include(plaintext)
    end
  end

  describe 'NoMethodError 收口' do
    it '调用未声明方法时错误消息不含明文' do
      error = begin
        secret.some_typo_method
      rescue NoMethodError => e
        e
      end
      expect(error.message).not_to include(plaintext)
      expect(error.message).to include('[REDACTED]')
      expect(error.message).to include('some_typo_method')
    end
  end

  describe '明文凭据操作' do
    it 'unwrap 是唯一明文出口' do
      expect(secret.unwrap).to eq(plaintext)
      expect(secret.__getobj__).to eq(plaintext)
    end

    it '常用查询方法正常工作且不泄露' do
      expect(secret.length).to eq(plaintext.length)
      expect(secret.bytesize).to eq(plaintext.bytesize)
      expect(secret).not_to be_empty
      expect(secret.start_with?('sk-live-')).to be(true)
      expect(secret.end_with?('secret')).to be(true)
      expect(secret.include?('AAAA')).to be(true)
      expect(secret.match?(/\Ask-/)).to be(true)
    end

    it '相等性可用' do
      expect(secret).to eq(described_class.new(plaintext))
      expect(secret).to eq(plaintext)
      expect(secret).not_to eq(described_class.new('other'))
      expect(secret.eql?(described_class.new(plaintext))).to be(true)
      expect(secret.hash).to eq(plaintext.hash)
    end
  end

  describe '序列化与反射失败关闭' do
    it 'Marshal/YAML 被拒绝' do
      expect { Marshal.dump(secret) }.to raise_error(TypeError)
      expect { YAML.dump(secret) }.to raise_error(TypeError)
    end

    it 'instance_variables 为空,反射拿不到内部字符串' do
      expect(secret.instance_variables).to eq([])
      expect { secret.instance_variable_get(:@value) }
        .to raise_error(NameError)
    end

    it '对象自身冻结' do
      expect(secret).to be_frozen
    end
  end
end
