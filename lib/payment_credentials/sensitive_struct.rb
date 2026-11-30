# frozen_string_literal: true

require 'digest'
require 'json'

module PaymentCredentials
  # SensitiveStruct 解决 Struct 子类绕过覆盖的问题:
  # Struct 自带 C 实现的 inspect/to_h/deconstruct,普通继承链上的
  # 方法覆盖拿它们没办法,必须用 prepend 把脱敏实现顶到方法链最前面。
  #
  # 用法:
  #   class ApiKey < PaymentCredentials.sensitive_struct(:merchant_id, :key, :label)
  #     sensitive :key
  #     safe :merchant_id, :label
  #   end
  module SensitiveStruct
    def self.included(base)
      raise "#{base} must be a Struct" unless base.ancestors.include?(Struct)

      base.extend(ClassMethods)
      base.prepend(InstanceOverrides)

      # Struct 子类再被继承时,新类的 C 层 inspect 会回到方法链前面,
      # 必须给每个子孙类重新 prepend 覆盖模块,并继承字段声明。
      base.singleton_class.send(:define_method, :inherited) do |subclass|
        subclass.prepend(InstanceOverrides)
        subclass.instance_variable_set(:@safe_fields, safe_fields.dup)
        subclass.instance_variable_set(:@sensitive_fields, sensitive_fields.dup)
      end
    end

    module ClassMethods
      def safe(*names)
        @safe_fields ||= []
        names.each do |name|
          @safe_fields << name.to_sym unless @safe_fields.include?(name.to_sym)
        end
      end

      def sensitive(*names)
        @sensitive_fields ||= []
        names.each do |name|
          @sensitive_fields << name.to_sym unless @sensitive_fields.include?(name.to_sym)
        end
      end

      def safe_fields
        @safe_fields ||= []
      end

      def sensitive_fields
        @sensitive_fields ||= []
      end
    end

    module InstanceOverrides
      def inspect
        segments = members.map do |member|
          value = public_send(member)
          rendered = sensitive?(member) ? marker_for(value) : value.inspect
          "#{member}=#{rendered}"
        end
        "#<struct #{self.class.name || 'Struct'} #{segments.join(', ')}>"
      end

      alias_method :to_s, :inspect

      def pretty_print(pp)
        pp.group(1, "#<struct #{self.class.name || 'Struct'}", '>') do
          pp.seplist(members, -> { pp.text(',') }) do |member|
            value = public_send(member)
            rendered = sensitive?(member) ? marker_for(value) : value
            pp.group do
              pp.text(" #{member}=")
              pp.pp(rendered)
            end
          end
        end
      end

      # to_h 是 Struct 最大的反射式泄漏口(日志/Hash 转换都会调它),
      # 默认输出脱敏版;确实需要明文时只能显式调 to_unsafe_h。
      def to_h
        members.each_with_object({}) do |member, hash|
          value = public_send(member)
          hash[member] = sensitive?(member) ? marker_for(value) : value
        end
      end

      # Ruby 2.6 的 Struct 没有 deconstruct,定义时不能用 alias 指向不存在的
      # 原方法;两种模式分别给脱敏结果。
      def deconstruct
        members.map do |member|
          value = public_send(member)
          sensitive?(member) ? marker_for(value) : value
        end
      end

      def deconstruct_keys(keys)
        selected = keys.nil? ? members : members & keys
        selected.each_with_object({}) do |member, hash|
          value = public_send(member)
          hash[member] = sensitive?(member) ? marker_for(value) : value
        end
      end

      def as_json(_options = nil)
        to_h.transform_values do |value|
          value.is_a?(String) && value.start_with?(Redactable::REDACTED) ? value : value
        end
      end

      def to_json(_options = nil)
        JSON.generate(as_json)
      end

      def marshal_dump
        raise TypeError,
              "cannot Marshal struct #{self.class}: use to_h/dump for redacted output, or an explicit encrypted export"
      end

      def encode_with(_coder)
        raise TypeError,
              "cannot YAML-dump struct #{self.class}: use to_h/dump for redacted output, or an explicit encrypted export"
      end

      # 明文逃生舱:名字刻意写得扎眼,代码审查里一眼可见。
      def to_unsafe_h
        members.each_with_object({}) { |member, hash| hash[member] = public_send(member) }
      end

      private

      def sensitive?(member)
        self.class.sensitive_fields.include?(member)
      end

      def marker_for(value)
        return nil if value.nil?
        "#{Redactable::REDACTED} fp:#{Digest::SHA256.hexdigest("#{Redactable.salt}:#{value}")[0, Redactable::FINGERPRINT_LENGTH]}"
      end
    end
  end

  module_function

  # 工厂:PaymentCredentials.sensitive_struct(:a, :b)
  def sensitive_struct(*members)
    Struct.new(*members) do
      include SensitiveStruct
    end
  end
end
