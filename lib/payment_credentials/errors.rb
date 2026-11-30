# frozen_string_literal: true

module PaymentCredentials
  # 密钥不存在/已失效。消息里只允许出现商户号这类排查字段,
  # 绝不允许出现密钥本体。
  class CredentialNotFound < SensitiveError; end

  # 签名校验失败。常见错误写法是把参与签名的密钥拼进消息,
  # 基类的入口脱敏会把凭据对象收成 redacted_inspect。
  class SignatureMismatch < SensitiveError; end

  # 配置不完整(例如缺少必填字段)。
  class CredentialConfigurationError < SensitiveError; end
end
