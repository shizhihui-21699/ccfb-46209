# PaymentCredentials —— 商户凭据脱敏输出管控

对账服务商户密钥泄漏的修复实现。事故根因:商户密钥存在凭据对象的实例变量里,
而 Ruby 在多条路径上会自动展开实例变量,错误监控平台因此频繁收到完整密钥。

## 事故对应的泄漏路径与收口方式

| # | 泄漏路径 | 触发方式 | 本库的收口 |
|---|---|---|---|
| 1 | `Object#inspect` | `p obj`、日志 gem、**NoMethodError 消息** | `prepend` 覆盖 `inspect`,白名单字段渲染 |
| 2 | `to_s` / 字符串插值 | `"#{obj}"`、`puts`、`String(obj)` | `to_s` 指向同一脱敏检视;不实现 `to_str`,隐式转换直接 TypeError |
| 3 | `pretty_print` | `pp`、IRb 回显 | 独立实现 `pretty_print`,与 inspect 不共享代码路径 |
| 4 | JSON 序列化 | 异常上下文 JSON 上报、`JSON.dump` | 覆盖 `as_json`/`to_json`,敏感字段输出 `[REDACTED] fp:xxxxxxxx` |
| 5 | `Marshal` | 缓存、队列、进程间传递 | C 层绕过 Ruby 方法,**失败关闭**(TypeError),只允许 `export_safe` |
| 6 | `YAML` | Psych 转储、调试转储 | 覆盖 `encode_with` 抛错,**失败关闭** |
| 7 | 反射 | `instance_variables`、ActiveSupport `instance_values` | 敏感 ivar 从 `instance_variables` 隐藏,`instance_variable_get/set` 拒绝 |
| 8 | 异常消息 | `raise "...#{cred}"`、`full_message` | `SensitiveError` 入口递归脱敏,`inspect`/`full_message` 不展开 ivar |
| 9 | **裸密钥字符串** | 对密钥调不存在的方法,消息由 `String#inspect` 生成 | 密钥统一包成 `SensitiveString`,无 `method_missing` 委派,错误消息只含脱敏检视 |
| 10 | Struct 自带方法 | `Struct#inspect`/`to_h`/`deconstruct` | `SensitiveStruct` 用 `prepend` 顶掉 C 实现,`inherited` 钩子覆盖孙子类 |

## 核心取舍

### 1. 白名单制,不是黑名单制

只有用 `safe_field` 声明的字段才出现在检视输出里;未声明的 ivar **天然不显示**。
子类新增字段忘记声明时,默认结果是"看不见",而不是"漏出去"。

```ruby
class MerchantCredential
  include PaymentCredentials::Redactable

  safe_field :merchant_id, :channel, :environment, :key_version, :created_at
  sensitive_field :api_key, :signing_secret, :webhook_secret
end
```

排查需要的非敏感字段(商户号、渠道、环境、密钥版本、时间戳)原样可见,
敏感字段只显示 `[REDACTED] fp:3a9f1c2b`。指纹是 HMAC 盐化 SHA256 的前 8 位,
用于客服侧比对"两个密钥是否同一把",不可逆推出明文。

### 2. 序列化失败关闭,而不是"尽量脱敏"

`Marshal.dump` 和 `YAML.dump` 在 C 层直接转储实例变量,绕过一切 Ruby 方法覆盖,
没有可靠的白名单拦截点。本库选择直接抛 `TypeError`:

- 需要进缓存/队列/落库 → 走显式的 `export_safe` / `dump_safe`(脱敏 Hash / JSON)
- 确实需要持久化明文 → 必须显式 `unwrap` 后接加密层,代码审查可 grep `unwrap`
- `import_safe` 只还原安全字段,密钥留空,强制走受控的密钥注入渠道

### 3. `SensitiveString` 不做 `method_missing` 委派

最初的实现把字符串方法委派给底层明文,结果发现:一旦调用了不存在的方法,
NoMethodError 的接收方是**裸 String**,错误消息由 `String#inspect` 生成,
完整密钥直接进异常——正是本次事故路径。因此:

- 只显式声明常用无泄漏方法(`length`、`start_with?`、`match?` 等)
- 未声明方法在包装层报错,消息里只有脱敏检视
- 不实现 `to_str`:拼接(`"x" + secret`)、隐式转换全部 TypeError,
  逼出显式 `unwrap`,每处明文使用都可审查
- 构造即冻结

### 4. Struct 单独处理

`Struct` 的 `inspect`/`to_h` 是 C 实现,普通继承链的覆盖对它无效。
`SensitiveStruct` 用 `prepend` 把脱敏实现顶到方法链最前,并通过 `inherited`
钩子保证**孙子类**也被覆盖(测试固化了这个绕过场景)。
`to_h` 默认脱敏,明文只能走名字刻意扎眼的 `to_unsafe_h`。

### 5. 反射只隐藏"声明过的敏感字段"

`instance_variables` 对敏感 ivar 隐身,挡住 ActiveSupport `instance_values`
这类反射式序列化。但**未声明的 ivar 不会被主动隐藏**——库无法判断它是否敏感,
只能保证它不进任何检视/序列化输出。代码评审须要求所有密钥走 `sensitive_field`。

## 库层面管不住的残留面(需运维/平台侧控制)

1. **`ObjectSpace.dump_all` 整堆转储**:直接读取进程内存,任何 Ruby 对象
   都无法防御(已实测确认明文会出现)。生产环境应禁止非受控的内存转储权限。
2. **核心转储(core dump)与调试器断点**:同理属于运行时内存取证。
3. **`unwrap` 之后的明文**:一旦显式取出,责任转移到调用方;
   签名/HMAC 方法内明文只存活于方法栈,不写 ivar、不进返回值。
4. **进程环境变量/启动参数里的密钥**:在对象构造之前就已存在,不在本库范围。

## 与错误监控平台的集成

### Sentry(Raven / sentry-ruby)

`SensitiveError#as_json` 已脱敏;再配一道 processor 兜底,防止其他异常夹带:

```ruby
# config/initializers/sentry.rb
Sentry.init do |config|
  config.before_send = lambda do |event, hint|
    # 异常消息已由 SensitiveError 收口;这里递归扫描整个事件载荷
    PaymentCredentials::Redactable.redact(event.to_h)
    event
  end
end
```

### 日志

```ruby
# 安全:inspect/to_s 已脱敏
logger.info("processing credential #{credential}")
logger.error(PaymentCredentials::SignatureMismatch.new("bad sig", context: { c: credential }))

# 禁止:grep 代码库时这一行必须能被找到并审查
logger.debug(credential.api_key.unwrap)
```

## 用法速览

```ruby
cred = PaymentCredentials::MerchantCredential.new(
  merchant_id: 'M10086', channel: 'wechatpay', environment: 'production',
  key_version: 3,
  api_key: 'sk-live-...', signing_secret: '...', webhook_secret: '...'
)

cred.inspect            # 白名单 + [REDACTED] fp:...
"#{cred}"               # 同上(to_s 收口)
cred.to_json            # 安全字段原值,敏感字段脱敏
cred.sign(payload)      # 方法栈内使用明文,返回 HMAC
cred.rotate(api_key: k) # 返回冻结的新对象,旧对象不可变
# Marshal.dump(cred)    # => TypeError
# YAML.dump(cred)       # => TypeError
cred.export_safe        # => 脱敏 Hash,唯一合法的跨边界导出
```

## 测试

```bash
rake spec      # 或:rspec(系统自带 RSpec 3.12,无需联网安装)
```

59 个用例覆盖:每条输出路径的密钥扫描、NoMethodError 收口、Marshal/YAML
失败关闭、反射隐藏、Struct 孙子类绕过、异常全链路、子类字段继承、
盐隔离与指纹稳定性。另含一个对抗性脚本思路(见 spec 中的
`all_output_text` 汇总扫描),对所有输出面做明文字符串包含断言。
