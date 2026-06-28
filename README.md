# OSS Scan — Burp Suite 云存储安全扫描插件

> 🔍 一款强大的 Burp Suite 被动+主动安全扫描扩展，自动检测云对象存储（OSS/Bucket）的安全配置漏洞。

## 📋 项目信息

| 项目 | 内容 |
|------|------|
| **版本** | 1.7.0 |
| **语言** | Java 17 |
| **构建工具** | Maven |
| **类型** | Burp Suite 扩展 (JAR) |

## ✨ 功能特点

### 🎯 核心功能

- **被动扫描** — 自动拦截 Burp 代理流量，实时检测云存储 URL 并发送安全探测请求
- **主动扫描** — 提供独立的主动扫描界面，支持手动输入目标 URL 进行检测
- **多厂商覆盖** — 支持 **9 大**云存储厂商的检测（阿里云 OSS、AWS S3、腾讯云 COS、华为云 OBS、天翼云 ZOS、京东云 OSS、七牛云、MinIO、Google Cloud Storage）
- **证据驱动识别** — 通过响应头特征 + URL 正则 + 主机名线索三层证据驱动机制精准识别存储类型
- **自动化 POC** — 自动发送针对性 POC 请求，全面检测安全配置缺陷

### 🔬 支持的检测项 (6 类)

| 检测项 | 说明 |
|--------|------|
| **Bucket 遍历** | 检测是否可匿名列出 Bucket 对象列表 |
| **ACL 可读** | 检测 Bucket 访问控制列表是否公开可读 |
| **权限策略** | 检测 IAM 策略是否存在公开访问风险 |
| **Bucket 接管** | 检测已删除 Bucket 是否可被重新注册接管 |
| **解析漏洞** | 利用 `response-content-type` 参数测试响应操纵可能性 |
| **文件上传** | 测试匿名 PUT 上传权限（含 GET 二次验证，避免网关误报） |

### ⚡ 性能优化

- **多级去重** — 基于 6 小时 TTL 的五级去重机制（目标主机/POC 请求/解析漏洞/PUT 尝试/PUT 结果），避免重复扫描
- **父目录跳过策略** — 智能跳过无效路径，避免无效探测
- **速率限制** — 每主机每分钟最多 540 个请求的滑动窗口限流
- **不可达主机跳过** — 连续 3 次不可达自动跳过 30 分钟
- **Profile 缓存** — 存储厂商特征 6 小时缓存
- **PUT 策略优化** — 倒序目录尝试 + 根目录优先，快速确认上传权限
- **脏文件清理探测** — 前置探测避免对已清理文件进行无效测试
- **文件 URL 弱候选策略** — 对未识别存储特征的 URL 仍保持检测能力

### 🖥️ UI 界面

集成在 Burp Suite 中的三个子标签页：

1. **被动扫描结果** — 展示所有被动发现的云存储扫描结果，支持排序、筛选、右键操作
2. **主动扫描** — 支持手动输入目标 URL 执行定向扫描
3. **配置面板** — 可视化配置全局开关、调试模式、POC 类型、域名过滤等

### 📝 日志系统

- `DebugLog` — 多级调试日志，支持 UI 实时绑定
- `VulnLogger` — 漏洞专用日志，按天轮转，记录完整的请求/响应详情

---

## 🚀 编译构建

```bash
# 编译打包（需要 JDK 17+ 和 Maven）
mvn clean package
```

编译后会在 `target/` 目录生成：
| 文件 | 说明 |
|------|------|
| `oss-scan.jar` | 精简 JAR（不含依赖） |
| `oss-scan-jar-with-dependencies.jar` | **完整 JAR（推荐使用）** |

## 🔧 安装使用

1. 打开 Burp Suite → **Extender** → **Extensions** → **Add**
2. Extension Type 选择 **Java**
3. 选择 `oss-scan-jar-with-dependencies.jar`
4. 加载成功后，Burp 主界面会出现 **OssScan** 标签页

## ⚙️ 配置说明

配置文件 `OssScan_config.json` 位于 Burp JVM 工作目录下：

```json
{
  "master_enabled": true,
  "scan_official_domains": false,
  "scan_response_body_for_non_file_requests": false,
  "official_domains_blocklist": [
    "alicdn.com",
    "alibabausercontent.com",
    "qq.com",
    "qcloud.la"
  ],
  "disabled_poc_types": []
}
```

| 配置项 | 类型 | 默认值 | 说明 |
|--------|------|--------|------|
| `master_enabled` | bool | `true` | **扩展总开关**。关闭后扩展不进行任何探测、POC 发送和检测。 |
| `scan_official_domains` | bool | `false` | **扫描官方云域名**。关闭时自动过滤阿里云 `aliyuncs.com`、腾讯云 `myqcloud.com` 等官方域名。开启后将包含官方域名的扫描。 |
| `scan_response_body_for_non_file_requests` | bool | `false` | **扫描非文件请求的响应体**。对无文件后缀的请求，也会从响应体中提取 URL 进行扫描。开启后会增加扫描覆盖范围，但可能产生更多请求。 |
| `official_domains_blocklist` | string[] | 见上方 | **官方域名黑名单**。`scan_official_domains` 关闭时，匹配此列表的域名会被跳过。可自行添加/删除需要过滤的域名。 |
| `disabled_poc_types` | string[] | `[]` | **禁用的 POC 类型**。在此列出要禁用的检测项（仅被动扫描生效），可选值：`BUCKET_LIST`（遍历）、`BUCKET_ACL`（ACL 可读）、`BUCKET_POLICY`（权限策略）、`BUCKET_TAKEOVER`（Bucket 接管）、`BUCKET_PARSE`（解析漏洞）、`BUCKET_PUT_UPLOAD`（文件上传）。 |

也可在 Burp 的 **OssScan → Config** 标签页中直接可视配置。

## ☁️ 支持的云存储厂商

| 厂商 | 类型 | 检测特征 |
|------|------|---------|
| **阿里云 OSS** | OSS | 域名 `*.aliyuncs.com`、响应头 `x-oss-*` |
| **AWS S3** | S3 | 域名 `*.s3*.amazonaws.com`、响应头 `x-amz-*` |
| **腾讯云 COS** | S3 | 域名 `*.cos.*.myqcloud.com`、响应头 `x-cos-*` |
| **华为云 OBS** | S3 | 域名 `*.obs.*.myhuaweicloud.com`、响应头 `x-obs-*` |
| **天翼云 ZOS** | S3 | 域名 `*.zos.ctyun.cn` |
| **京东云 OSS** | S3 | 域名 `*.jcloud.com` |
| **七牛云** | — | 域名 `*.qnssl.com`、响应头 `x-qiniu` |
| **MinIO** | S3 | 响应头 `x-minio` / `Server: MinIO` |
| **Google Cloud Storage** | GCS | 域名 `*.googleapis.com`、响应头 `x-goog-*` |

## 👨‍💻 开发

```bash
# 仅编译
mvn compile

# 编译并运行测试
mvn test

# 打包
mvn clean package
```

## 📄 许可证

本项目仅供授权的安全测试使用。请遵守当地法律法规，未经授权不得对目标系统进行测试。



