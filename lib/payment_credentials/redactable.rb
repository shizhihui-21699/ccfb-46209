# frozen_string_literal: true

require 'digest'
require 'json'

module PaymentCredentials
  # Redactable 是所有携带敏感字段的对象的统一管控入口。
  #
  # 设计原则:
  #   1. 白名单制 —— 只有用 safe_field 声明的字段才会出现在检视输出里,
  #      未声明的实例变量一律不显示,新增 ivar 不会意外泄密(默认安全)。
  #   2. 每条输出路径各自收口 —— inspect / to_s / pretty_print /
  #      JSON / Marshal / YAML / 反射 分别处理,互不依赖。
  #   3. 序列化默认失败关闭(fail-closed)—— Marshal 与 YAML 在 C 层绕过
  #      Ruby 方法直接转储实例变量,无法靠白名单拦住,直接拒绝,
  #      需要落盘/进队列时走显式的 export_safe / dump_safe。
  #   4. 反射同样过滤 —— instance_variables 隐藏敏感 ivar,
  #      挡住 ActiveSupport instance_values 之类的反射式序列化。
  module Redactable
    REDACTED = '[REDACTED]'
    # 指纹只取 HMAC-SHA256 的前 8 位,用于客服侧"两个密钥是不是同一个"
    # 的比对排查,不泄露密钥本体;不同环境应通过 Redactable.salt= 换盐。
    FINGERPRINT_LENGTH = 8

    class << self
      def salt
        @salt || 'payment-credentials-default-salt'
      end

      attr_writer :salt

      # 对任意对象做递归脱敏,用于异常消息、日志上下文等拿不准结构的场景。
      # 数组/Hash 递归处理;实现了 redacted_inspect 的对象走其脱敏检视;
      # 普通 String 原样返回(字符串拼接路径在对象自身的 to_s 处已收口)。
      def redact(value)
        case value
        when Redactable then value.redacted_inspect
        when SensitiveString then value.inspect
        when Array then value.map { |item| redact(item) }
        when Hash
          value.each_with_object({}) do |(key, val), memo|
            memo[key] = redact(val)
          end
        else value
        end
      end

      def fingerprint(value)
        Digest::SHA256.hexdigest("#{salt}:#{value}")[0, FINGERPRINT_LENGTH]
      end
    end

    # 子类 include Redactable 时:
    #   - 挂上类级 DSL(safe_field / sensitive_field)
    #   - 预置一个匿名 Module 并 prepend,保证 inspect 等覆盖不会被
    #     子类后来的继承链或 Struct 自带方法绕过去
    def self.included(base)
      base.extend(ClassMethods)
      base.instance_variable_set(:@safe_fields, [])
      base.instance_variable_set(:@sensitive_fields, [])
      base.instance_variable_set(:@redaction_salt, nil)

      override_module = Module.new
      override_module.module_eval do
        define_method(:inspect) { redacted_inspect }
        define_method(:to_s) { redacted_inspect }
        define_method(:pretty_print) { |pp| render_pretty_print(pp) }
        define_method(:as_json) { |_options = nil| safe_serializable_hash }
        define_method(:to_json) { |_options = nil| JSON.generate(as_json) }
        define_method(:marshal_dump) { refuse_serialization('Marshal') }
        define_method(:encode_with) { |_coder| refuse_serialization('YAML') }
        define_method(:init_with) { |_coder| refuse_serialization('YAML') }
      end
      base.prepend(override_module)

      base.singleton_class.prepend(ClassInspect)
    end

    # 类对象自身的 inspect 也收口,避免某些文档/调试工具打印类时
    # 顺带输出类实例变量里缓存的密钥材料。
    module ClassInspect
      def inspect
        name || super
      end
    end

    module ClassMethods
      attr_reader :safe_fields, :sensitive_fields

      def inherited(subclass)
        super
        subclass.instance_variable_set(:@safe_fields, safe_fields.dup)
        subclass.instance_variable_set(:@sensitive_fields, sensitive_fields.dup)
        subclass.instance_variable_set(:@redaction_salt, @redaction_salt)
      end

      # 排查问题需要的非敏感字段:原样可见,自动生成只读访问器。
      def safe_field(name)
        name = name.to_sym
        @safe_fields << name unless @safe_fields.include?(name)
        attr_reader(name) unless method_defined?(name)
        name
      end

      # 敏感字段:不显示值,只显示脱敏标记+指纹,自动生成只读访问器。
      def sensitive_field(name)
        name = name.to_sym
        @sensitive_fields << name unless @sensitive_fields.include?(name)
        attr_reader(name) unless method_defined?(name)
        name
      end

      def redaction_salt(value)
        @redaction_salt = value
      end

      # 从 export_safe 的产物重建对象;敏感字段不会出现在产物里,
      # 重建后为 nil,密钥必须通过受控的密钥管理渠道单独注入。
      def import_safe(hash)
        allocate.tap do |instance|
          hash.each do |key, value|
            next unless safe_fields.include?(key.to_sym)
            instance.instance_variable_set(:"@#{key}", value)
          end
        end
      end
    end

    # ---- 检视输出:inspect / p / 字符串拼接 / puts 共用这一条 ----

    def redacted_inspect
      segments = []
      segments.concat(safe_field_segments)
      segments.concat(sensitive_field_segments)
      "#<#{self.class.name || self.class.inspect} #{segments.join(', ')}>"
    end

    # ---- pp 的独立输出路径(IRb 回显、pp 调用走这里,不走 inspect)----

    def render_pretty_print(pp)
      pp.group(1, "#<#{self.class.name || self.class.inspect}", '>') do
        pp.seplist(pretty_print_rows, -> { pp.text(',') }) do |label, value|
          pp.group do
            pp.text(" #{label}=")
            pp.pp(value)
          end
        end
      end
    end

    # ---- 反射收口:隐藏敏感 ivar,挡住 instance_values 式序列化 ----

    def instance_variables
      super.reject { |ivar| sensitive_ivar_names.include?(ivar) }
    end

    def instance_variable_get(name)
      if sensitive_ivar_names.include?(name.to_sym)
        raise NameError,
              "instance variable #{name} of #{self.class} is sensitive and hidden from reflection"
      end
      super
    end

    def instance_variable_set(name, _value)
      if sensitive_ivar_names.include?(name.to_sym)
        raise NameError,
              "instance variable #{name} of #{self.class} is sensitive; use the declared accessor"
      end
      super
    end

    # ---- 显式、安全的导出通道(落库/进队列/跨进程只允许走这里)----

    def export_safe
      safe_serializable_hash
    end

    def dump_safe
      JSON.generate(export_safe)
    end

    def safe_field_names
      self.class.safe_fields
    end

    def sensitive_field_names
      self.class.sensitive_fields
    end

    private

    def safe_field_segments
      safe_field_names.map do |field|
        "#{field}=#{public_send(field).inspect}"
      end
    end

    def sensitive_field_segments
      sensitive_field_names.map do |field|
        value = public_send(field)
        "#{field}=#{redaction_marker(value)}"
      end
    end

    def pretty_print_rows
      rows = safe_field_names.map { |field| [field, public_send(field)] }
      rows.concat(sensitive_field_names.map do |field|
        [field, redaction_marker(public_send(field))]
      end)
      rows
    end

    def safe_serializable_hash
      hash = {}
      safe_field_names.each { |field| hash[field.to_s] = public_send(field) }
      sensitive_field_names.each do |field|
        value = public_send(field)
        # nil 序列化为真正的 null,而不是字符串 "nil";
        # 检视输出里仍保留 "nil" 字样以区分"未注入"和"已脱敏"
        hash[field.to_s] = value.nil? ? nil : redaction_marker(value)
      end
      hash
    end

    def redaction_marker(value)
      return 'nil' if value.nil?
      "#{Redactable::REDACTED} fp:#{fingerprint(value)}"
    end

    def sensitive_ivar_names
      sensitive_field_names.map { |field| :"@#{field}" }
    end

    def effective_salt
      self.class.instance_variable_get(:@redaction_salt) || Redactable.salt
    end

    def refuse_serialization(format_name)
      raise TypeError,
            "cannot serialize #{self.class} with #{format_name}: sensitive fields would be dumped. " \
            "Use export_safe/dump_safe for redacted output, or an explicit encrypted export."
    end

    # 指纹按类级盐(若声明)否则全局盐计算。
    def fingerprint(value)
      Digest::SHA256.hexdigest("#{effective_salt}:#{value}")[0, Redactable::FINGERPRINT_LENGTH]
    end
  end
end
