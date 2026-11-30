# frozen_string_literal: true

require 'digest'
require 'json'

module PaymentCredentials
  # SensitiveString 包装裸密钥字符串,补上类级覆盖管不到的最后一块:
  # 对密钥"本身"调用不存在的方法时,NoMethodError 的消息由 String#inspect
  # 生成,凭据类的 inspect 覆盖拦不住它。包装后错误消息走本类的 inspect。
  #
  # 刻意不实现 to_str:隐式字符串转换(插值、字符串 +、IO 写入)全部落到
  # to_s,而 to_s 是脱敏的。需要明文的签名/HMAC 代码必须显式 unwrap,
  # 让每一处明文使用都可被代码审查 grep 到。
  class SensitiveString
    REDACTED = Redactable::REDACTED

    def initialize(value, salt: nil)
      raise ArgumentError, 'SensitiveString wraps a String only' unless value.is_a?(String)
      @value = value.dup.freeze
      @salt = salt
      freeze
    end

    # 唯一的明文出口:显式、可 grep。
    def unwrap
      @value
    end
    alias_method :__getobj__, :unwrap

    # 任何隐式/检视路径都不暴露明文。
    def inspect
      "#<#{self.class.name || self.class} #{redacted}>"
    end

    def to_s
      redacted
    end

    def pretty_print(pp)
      pp.text(inspect)
    end

    def as_json(_options = nil)
      redacted
    end

    def to_json(_options = nil)
      JSON.generate(redacted)
    end

    # C 层序列化直接绕过 Ruby 方法,只能失败关闭。
    def marshal_dump
      raise TypeError,
            "cannot Marshal a #{self.class}: use unwrap inside an explicit, encrypted export"
    end

    def encode_with(_coder)
      raise TypeError,
            "cannot YAML-dump a #{self.class}: use unwrap inside an explicit, encrypted export"
    end

    # 比较与常用查询可以正常工作,但不经过任何字符串转换。
    def ==(other)
      other.is_a?(SensitiveString) ? @value == other.unwrap : @value == other
    end
    alias_method :eql?, :==

    def hash
      @value.hash
    end

    def length
      @value.length
    end
    alias_method :size, :length

    def empty?
      @value.empty?
    end

    def start_with?(*prefixes)
      @value.start_with?(*prefixes)
    end

    def end_with?(*suffixes)
      @value.end_with?(*suffixes)
    end

    def include?(substring)
      @value.include?(substring)
    end

    def match?(pattern, position = 0)
      @value.match?(pattern, position)
    end

    def bytesize
      @value.bytesize
    end

    def encoding
      @value.encoding
    end

    # 反射收口:instance_variables / instance_variable_get 不暴露内部字符串。
    def instance_variables
      []
    end

    def instance_variable_get(name)
      raise NameError, "no instance variable #{name} accessible on #{self.class}"
    end

    # 注意:刻意不做 method_missing 委派。
    # 委派给底层明文 String 后,一旦方法不存在,NoMethodError 的接收方
    # 是裸 String,错误消息会由 String#inspect 生成并带上完整密钥 ——
    # 这正是本次事故的泄漏路径。需要什么字符串能力就在上面显式声明,
    # 缺失方法直接在包装层报错,消息里只有脱敏检视。

    private

    def redacted
      "#{REDACTED} fp:#{fingerprint}"
    end

    def fingerprint
      Digest::SHA256.hexdigest("#{@salt || Redactable.salt}:#{@value}")[0, Redactable::FINGERPRINT_LENGTH]
    end
  end
end
