# frozen_string_literal: true

require 'payment_credentials'
require 'json'
require 'yaml'
require 'pp'
require 'stringio'

RSpec.configure do |config|
  config.expect_with :rspec do |expectations|
    expectations.include_chain_clauses_in_custom_matcher_descriptions = true
  end
  config.disable_monkey_patching!
  config.order = :random
  Kernel.srand config.seed
end

module PaymentCredentials
  def self.build_credential(**overrides)
    defaults = {
      merchant_id: 'M10086',
      channel: 'wechatpay',
      environment: 'production',
      key_version: 3,
      api_key: 'sk-live-AAAA1111secret',
      signing_secret: 'sign-secret-XYZ',
      webhook_secret: 'wh-secret-999'
    }
    MerchantCredential.new(**defaults.merge(overrides))
  end

  # 测试专用:收集一个对象在所有常见输出路径下的全部文本,
  # 每个测试都对这份汇总做密钥扫描,避免漏掉某条路径。
  def self.all_output_text(object)
    io = StringIO.new
    PP.pp(object, io)
    [
      object.inspect,
      object.to_s,
      "interpolated:#{object}",
      io.string,
      JSON.generate(object.as_json),
      object.to_json
    ].join("\n")
  end
end
