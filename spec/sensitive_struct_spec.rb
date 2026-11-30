# frozen_string_literal: true

require 'spec_helper'

RSpec.describe 'SensitiveStruct' do
  let(:struct_class) do
    Class.new(PaymentCredentials.sensitive_struct(:merchant_id, :api_key, :label)) do
      safe :merchant_id, :label
      sensitive :api_key
    end
  end
  let(:plaintext) { 'struct-secret-7777' }
  let(:instance) { struct_class.new('M999', plaintext, 'primary') }

  def expect_no_leak(text)
    expect(text).not_to include(plaintext)
  end

  describe 'Struct 自带方法的覆盖' do
    it 'Struct 原生 inspect 被 prepend 顶掉,输出脱敏' do
      expect_no_leak(instance.inspect)
      expect(instance.inspect).to include('merchant_id="M999"')
      expect(instance.inspect).to include('api_key=[REDACTED] fp:')
    end

    it 'to_s 与插值脱敏' do
      expect_no_leak(instance.to_s)
      expect_no_leak("#{instance}")
    end

    it 'pp 路径脱敏' do
      io = StringIO.new
      PP.pp(instance, io)
      expect_no_leak(io.string)
      expect(io.string).to include('[REDACTED]')
    end

    it 'to_h 默认脱敏' do
      hash = instance.to_h
      expect(hash[:merchant_id]).to eq('M999')
      expect(hash[:api_key]).to match(/\[REDACTED\] fp:/)
      expect_no_leak(hash.inspect)
    end

    it 'deconstruct / deconstruct_keys 脱敏' do
      expect(instance.deconstruct[1]).to match(/\[REDACTED\] fp:/)
      expect_no_leak(instance.deconstruct.inspect)
      picked = instance.deconstruct_keys([:api_key])
      expect(picked[:api_key]).to match(/\[REDACTED\] fp:/)
      expect_no_leak(picked.inspect)
    end

    it 'JSON 序列化脱敏' do
      json = JSON.parse(instance.to_json)
      expect(json['merchant_id']).to eq('M999')
      expect(json['api_key']).to match(/\[REDACTED\]/)
      expect_no_leak(instance.to_json)
    end

    it 'Marshal/YAML 失败关闭' do
      expect { Marshal.dump(instance) }.to raise_error(TypeError)
      expect { YAML.dump(instance) }.to raise_error(TypeError)
    end
  end

  describe '明文逃生舱' do
    it 'to_unsafe_h 名字显式,确实能拿到明文(受控场景使用)' do
      expect(instance.to_unsafe_h[:api_key]).to eq(plaintext)
    end
  end

  describe '绕过尝试' do
    it '子类追加方法无法绕过 inspect 覆盖(prepend 位于方法链最前)' do
      subclass = Class.new(struct_class) do
        def leaky_inspect
          # 即使子类自己想展开,公开方法拿到的成员值仍是 SensitiveString 或明文
          # 这里验证的是 inspect 方法解析优先级
          inspect
        end
      end
      child = subclass.new('M999', plaintext, 'primary')
      expect_no_leak(child.leaky_inspect)
      expect_no_leak(child.inspect)
      # prepend 的覆盖模块在祖先链中位于类本身之前
      overrides = PaymentCredentials::SensitiveStruct::InstanceOverrides
      expect(struct_class.ancestors.index(overrides))
        .to be < struct_class.ancestors.index(struct_class)
      # 孙子类同样在类本身之前
      expect(subclass.ancestors.index(overrides))
        .to be < subclass.ancestors.index(subclass)
    end

    it '嵌套在普通 Struct/Array 中检视不泄露' do
      wrapper = Struct.new(:cred, :note).new(instance, 'n')
      expect(wrapper.inspect).not_to include(plaintext)
    end
  end
end
