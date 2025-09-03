Python 使用aioquic 发送quic包

# Code learning

### 代码结构（简化版）

```python
for config_info in configurations:
    # 配置和日志初始化
    async def _do_connect():
        async with connect(...) as client:
            # ... 请求、打印、保存 ...
            return response_info

    try:
        response_info = await asyncio.wait_for(_do_connect(), timeout=timeout)
        response_infos.append(response_info)
    except ...:
        continue

if len(response_infos) == 0:
    logger.error("所有配置都连接失败")
    return None

return response_infos
```

---

### 详细解释

#### 1. 配置轮询

- `for config_info in configurations:`  
  依次尝试三种不同的 QUIC 配置（宽松/标准/0.9），以最大限度兼容不同服务器。

#### 2. 日志目录和配置

- 日志目录 `quic_logs` 不存在就新建，用于保存 QUIC 的日志文件。
- 给当前配置加上 `quic_logger`，便于后续调试和分析。

#### 3. 内部异步函数 `_do_connect`

- 作用：**将 `async with` 封装起来**，方便用 `asyncio.wait_for` 加超时限制。
- 主要流程：
  - 用 QUIC 协议连目标主机（采用当前轮询到的配置）。
  - 连接成功后，发起 HTTP/3（或 H0）请求，获取页面内容。
  - 保存响应到本地 HTML 文件。
  - 打印包摘要和各种响应信息。
  - 打印重要响应头（如 content-type、server 等）。
  - 优雅关闭 QUIC 连接。
  - 返回 `response_info` 字典（包括响应码、时间、数据块等信息）。

#### 4. 用 `asyncio.wait_for` 加超时保护

- `await asyncio.wait_for(_do_connect(), timeout=timeout)`  
  如果整个连接与请求过程在 `timeout` 秒内没完成，就会抛出 `TimeoutError` 并进入异常处理。

#### 5. 结果收集

- 每次成功，都会将本次 `response_info` 记录到 `response_infos` 列表里。
- 失败则继续尝试下一个配置。

#### 6. 结束判断

- 如果所有配置都失败，`response_infos` 为空，则记录错误并返回 `None`。
- 至少有一次成功，则返回所有成功的 `response_info`（是个列表，可包含多种配置下的结果）。

---

### 你可以这样理解这段代码的用途

- 作为 QUIC HTTP/3 客户端测试工具，**自动尝试多种配置**，并详细记录、输出每次请求的结果。
- 避免单一配置不兼容导致全局失败，提高适配性和调试效率。
- 超时和异常都做了明确处理，**不会卡死**，每次尝试都独立安全。

---

### 关键技术点

- **异步 with 必须用 async 函数包裹后交给 wait_for**，这也是本代码最核心的点。
- 结果用列表收集，便于后续比较不同配置下的响应差异。
- 日志和异常都很详细，方便定位问题。

---

如果你想用一句话总结：  
**这段代码就是自动、多配置、带超时、带日志地测试一个主机的 QUIC（HTTP/3）连接，并把每次响应收集起来返回。**

---

如需提取核心逻辑、代码精简、结构优化或者对 `response_info` 结构详细解释，也可以再问！