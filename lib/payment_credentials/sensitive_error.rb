# frozen_string_literal: true

module PaymentCredentials
  # SensitiveError 是支付域所有异常的基类。
  #
  # 两个独立的泄漏口分别收口:
  #   1. 消息本身 —— raise "#{cred} ..." 或 raise(cred) 时,
  #      StandardError#inspect / full_message 会把对象展开进消息;
  #      这里在初始化时对消息做递归脱敏(凭据对象变成其 redacted_inspect)。
  #   2. 异常上挂的上下文 ivar —— 监控平台会序列化异常的实例变量,
  #      同样在入口处脱敏,并让 inspect 不展开 ivar。
  class SensitiveError < StandardError
    def initialize(message = nil, context: nil)
      super(message.nil? ? superclass_default_message : Redactable.redact(message))
      @context = context.nil? ? nil : Redactable.redact(context)
    end

    attr_reader :context

    # Exception#inspect 默认 "#<Class: message>" 已经够用,
    # 但显式覆盖一次,防止子类混入别的模块后回退到 Object#inspect
    # 把 ivar 全展开。
    def inspect
      "#<#{self.class.name || self.class}: #{message}>"
    end

    # full_message 是监控平台最常抓取的方法(did_you_mean 等也挂这里),
    # 固定走已脱敏的 message,不触碰 ivar。
    def full_message(**kwargs)
      "#{self.class}: #{message}".then do |base|
        kwargs[:highlight] ? "\e[1m#{base}\e[m" : base
      end
    end

    def as_json(_options = nil)
      {
        'error' => self.class.name,
        'message' => message,
        'context' => context
      }.reject { |_, value| value.nil? }
    end

    def to_json(options = nil)
      JSON.generate(as_json, options || {})
    end

    # 异常同样禁止 C 层转储,避免 @context 里残留任何引用被直接序列化。
    def marshal_dump
      raise TypeError,
            "cannot Marshal #{self.class}: serialize as_json/to_json instead"
    end

    def encode_with(_coder)
      raise TypeError,
            "cannot YAML-dump #{self.class}: serialize as_json/to_json instead"
    end

    private

    def superclass_default_message
      self.class.name || 'SensitiveError'
    end
  end
end
