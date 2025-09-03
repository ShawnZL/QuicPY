import argparse
import asyncio
import logging
import os
import pickle
import ssl
import time
import traceback
from collections import deque
from typing import BinaryIO, Callable, Deque, Dict, List, Optional, Union, cast
from urllib.parse import urlparse

import aioquic
import wsproto
import wsproto.events
from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h0.connection import H0_ALPN, H0Connection
from aioquic.h3.connection import H3_ALPN, ErrorCode, H3Connection
from aioquic.h3.events import (
    DataReceived,
    H3Event,
    HeadersReceived,
    PushPromiseReceived,
)
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import QuicEvent
from aioquic.quic.logger import QuicFileLogger
from aioquic.quic.packet import QuicProtocolVersion
from aioquic.tls import CipherSuite, SessionTicket

try:
    import uvloop
except ImportError:
    uvloop = None

logger = logging.getLogger("quic_client")

HttpConnection = Union[H0Connection, H3Connection]

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Safari/537.36"


class URL:
    def __init__(self, url: str) -> None:
        parsed = urlparse(url)

        self.authority = parsed.netloc
        self.full_path = parsed.path or "/"
        if parsed.query:
            self.full_path += "?" + parsed.query
        self.scheme = parsed.scheme


class HttpRequest:
    def __init__(
            self,
            method: str,
            url: URL,
            content: bytes = b"",
            headers: Optional[Dict] = None,
    ) -> None:
        if headers is None:
            headers = {}

        self.content = content
        self.headers = headers
        self.method = method
        self.url = url


class QuicHttpClient(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)

        self.pushes: Dict[int, Deque[H3Event]] = {}
        self._http: Optional[HttpConnection] = None
        self._request_events: Dict[int, Deque[H3Event]] = {}
        self._request_waiter: Dict[int, asyncio.Future[Deque[H3Event]]] = {}

        # 存储接收到的包信息
        self.received_packets = []
        self.response_data = b""
        self.response_headers = {}
        self.connection_events = []

        if self._quic.configuration.alpn_protocols[0].startswith("hq-"):
            self._http = H0Connection(self._quic)
        else:
            self._http = H3Connection(self._quic)

    async def get_page(self, url: str, headers: Optional[Dict] = None) -> Dict:
        """
        获取指定URL的页面
        """
        if headers is None:
            headers = {
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
                "Accept-Encoding": "gzip, deflate, br",
                "Cache-Control": "no-cache",
                "Pragma": "no-cache",
                "Upgrade-Insecure-Requests": "1",
            }

        logger.info(f"正在请求: {url}")

        start_time = time.time()
        try:
            http_events = await asyncio.wait_for(
                self._request(HttpRequest(method="GET", url=URL(url), headers=headers)),
                timeout=30.0  # 30秒超时
            )
            elapsed = time.time() - start_time

            # 分析响应
            response_info = self._analyze_response(http_events, elapsed)
            return response_info

        except asyncio.TimeoutError:
            logger.error("请求超时（30秒）")
            raise
        except Exception as e:
            logger.error(f"请求失败: {e}")
            logger.error(f"详细错误: {traceback.format_exc()}")
            raise

    def _analyze_response(self, http_events: Deque[H3Event], elapsed: float) -> Dict:
        """
        分析HTTP响应
        """
        response_info = {
            "elapsed_time": elapsed,
            "headers": {},
            "data_chunks": [],
            "total_bytes": 0,
            "status_code": None,
        }

        for event in http_events:
            if isinstance(event, HeadersReceived):
                logger.info("收到响应头:")
                for name, value in event.headers:
                    header_name = name.decode() if isinstance(name, bytes) else name
                    header_value = value.decode() if isinstance(value, bytes) else value
                    response_info["headers"][header_name] = header_value

                    # 打印重要的头部信息
                    if header_name.lower() in [':status', 'content-type', 'content-length', 'server']:
                        logger.info(f"  {header_name}: {header_value}")

                    if header_name == ':status':
                        response_info["status_code"] = int(header_value)

            elif isinstance(event, DataReceived):
                chunk_size = len(event.data)
                response_info["data_chunks"].append({
                    "size": chunk_size,
                    "data": event.data
                })
                response_info["total_bytes"] += chunk_size
                self.response_data += event.data

                logger.info(f"收到数据块: {chunk_size} 字节")

        logger.info(f"响应完成 - 总字节数: {response_info['total_bytes']}, 用时: {elapsed:.2f}秒")
        if elapsed > 0:
            logger.info(f"传输速度: {response_info['total_bytes'] * 8 / elapsed / 1000000:.3f} Mbps")

        return response_info

    def quic_event_received(self, event: QuicEvent) -> None:
        """
        接收QUIC事件并记录包信息
        """
        # 记录接收到的包信息
        packet_info = {
            "timestamp": time.time(),
            "event_type": type(event).__name__,
            "event_data": str(event)
        }
        self.received_packets.append(packet_info)

        # 记录连接事件
        if hasattr(event, 'connection_state'):
            self.connection_events.append(f"连接状态变化: {event.connection_state}")

        # 传递事件给HTTP层
        if self._http is not None:
            for http_event in self._http.handle_event(event):
                self.http_event_received(http_event)

    def http_event_received(self, event: H3Event) -> None:
        if isinstance(event, (HeadersReceived, DataReceived)):
            stream_id = event.stream_id
            if stream_id in self._request_events:
                self._request_events[event.stream_id].append(event)
                if event.stream_ended:
                    request_waiter = self._request_waiter.pop(stream_id)
                    request_waiter.set_result(self._request_events.pop(stream_id))
        elif isinstance(event, PushPromiseReceived):
            self.pushes[event.push_id] = deque()
            self.pushes[event.push_id].append(event)

    async def _request(self, request: HttpRequest) -> Deque[H3Event]:
        stream_id = self._quic.get_next_available_stream_id()

        # 构建请求头
        headers = [
            (b":method", request.method.encode()),
            (b":scheme", request.url.scheme.encode()),
            (b":authority", request.url.authority.encode()),
            (b":path", request.url.full_path.encode()),
            (b"user-agent", USER_AGENT.encode()),
        ]

        # 添加自定义头部
        for k, v in request.headers.items():
            headers.append((k.encode(), v.encode()))

        self._http.send_headers(
            stream_id=stream_id,
            headers=headers,
            end_stream=not request.content,
        )

        if request.content:
            self._http.send_data(
                stream_id=stream_id, data=request.content, end_stream=True
            )

        waiter = self._loop.create_future()
        self._request_events[stream_id] = deque()
        self._request_waiter[stream_id] = waiter
        self.transmit()

        return await asyncio.shield(waiter)

    def save_response_to_file(self, filename: str):
        """
        保存响应数据到文件
        """
        try:
            with open(filename, 'wb') as f:
                f.write(self.response_data)
            logger.info(f"响应数据已保存到: {filename}")
        except Exception as e:
            logger.error(f"保存文件失败: {e}")

    def print_packet_summary(self):
        """
        打印接收到的包摘要信息
        """
        logger.info(f"\n=== QUIC包摘要 ===")
        logger.info(f"总接收包数: {len(self.received_packets)}")

        if self.received_packets:
            event_types = {}
            for packet in self.received_packets:
                event_type = packet["event_type"]
                event_types[event_type] = event_types.get(event_type, 0) + 1

            for event_type, count in event_types.items():
                logger.info(f"  {event_type}: {count}")
        else:
            logger.info("  没有收到任何QUIC包")


def check_quic_support(host: str) -> bool:
    """
    检查主机是否支持QUIC
    """
    import socket

    logger.info(f"检查 {host} 的连接性...")
    try:
        # 首先检查基本的TCP连接
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        result = sock.connect_ex((host, 443))
        sock.close()

        if result == 0:
            logger.info("TCP连接正常")
            return True
        else:
            logger.warning(f"TCP连接失败，错误代码: {result}")
            return False
    except Exception as e:
        logger.error(f"连接检查失败: {e}")
        return False

async def test_quic_connection(host: str, path: str = "/", timeout: int = 10):
    """
    测试QUIC连接
    """
    # 首先检查连接性
    if not check_quic_support(host):
        logger.error(f"无法连接到 {host}")
        return None

    # 配置列表，从最兼容到最严格
    configurations = [
        {
            "name": "宽松配置（HTTP/3）",
            "config": QuicConfiguration(
                is_client=True,
                alpn_protocols=H3_ALPN,
                verify_mode=ssl.CERT_NONE,  # 不验证证书
                # verify_mode=ssl.CERT_REQUIRED,
                supported_versions=[QuicProtocolVersion.VERSION_1],
                # server_name="www.google.com", # 配置SNI info
            )
        },
        # {
        #     "name": "标准配置（HTTP/3）",
        #     "config": QuicConfiguration(
        #         is_client=True,
        #         alpn_protocols=H3_ALPN,
        #         verify_mode=ssl.CERT_REQUIRED,  # 验证证书
        #         # server_name="google.com", # 配置SNI info
        #     )
        # }#,
        # {
        #     "name": "HTTP/0.9配置",
        #     "config": QuicConfiguration(
        #         is_client=True,
        #         alpn_protocols=H0_ALPN,
        #         verify_mode=ssl.CERT_NONE,
        #     )
        # }
    ]

    response_infos = []
    for config_info in configurations:
        logger.info(f"\n尝试 {config_info['name']}...")
        configuration = config_info["config"]

        # 设置QUIC日志
        log_dir = "quic_logs"
        if not os.path.exists(log_dir):
            os.makedirs(log_dir)
        configuration.quic_logger = QuicFileLogger(log_dir)

        async def _do_connect():
            async with connect(
                host,
                443,
                configuration=configuration,
                create_protocol=QuicHttpClient,
                local_port=80,
            ) as client:
                client = cast(QuicHttpClient, client)
                logger.info(f"✓ 连接成功！使用 {config_info['name']}")

                # 请求页面
                url = f"https://{host}{path}"
                headers = [
                    (b":method", b"GET"),
                    (b":path", path.encode()),
                    (b":authority", host.encode()),  # 必须与SNI一致
                    (b":scheme", b"https"),
                    (b"user-agent", b"aioquic-client"),
                ]
                # response_info = await client.get_page(url)
                response_info = await client._send_request(url, headers=headers)

                # 保存响应
                filename = f"{host.replace('.', '_')}_response.html"
                client.save_response_to_file(filename)

                # 打印包摘要
                # client.print_packet_summary()

                # 打印响应信息
                print(f"\n=== 响应信息 ({config_info['name']}) ===")
                print(f"主机: {host}")
                print(f"路径: {path}")
                print(f"状态码: {response_info.get('status_code', '未知')}")
                print(f"响应时间: {response_info['elapsed_time']:.2f}秒")
                print(f"总字节数: {response_info['total_bytes']}")
                print(f"数据块数量: {len(response_info['data_chunks'])}")

                # if response_info['headers']:
                #     print("\n=== 重要响应头 ===")
                #     important_headers = ['content-type', 'content-length', 'server', 'date', 'alt-svc']
                #     for header in important_headers:
                #         if header in response_info['headers']:
                #             print(f"{header}: {response_info['headers'][header]}")

                # 优雅关闭连接
                client.close(error_code=ErrorCode.H3_NO_ERROR)

                return response_info

        try:
            response_info = await asyncio.wait_for(_do_connect(), timeout=timeout)
            logger.info(f"✗ response info {response_info}")
            response_infos.append(response_info)

        except asyncio.TimeoutError:
            logger.warning(f"✗ {config_info['name']} 连接超时")
            continue
        except Exception as e:
            logger.warning(f"✗ {config_info['name']} 连接失败: {e}")
            logger.debug(f"详细错误: {traceback.format_exc()}")
            continue

    if len(response_infos) == 0:
        logger.error("所有配置都连接失败")
        return None

    return response_infos

async def test_quic_handshake():
    configuration = QuicConfiguration(
        is_client=True,
        alpn_protocols=H3_ALPN,
        server_name="www.google.com",
        verify_mode=ssl.CERT_REQUIRED,
        supported_versions=[QuicProtocolVersion.VERSION_1],
    )

    async with connect(
        "www.google.com",
        443,
        configuration=configuration,
    )as client:
        stream_id = client._quic.get_next_available_stream_id()
        client._quic.send_headers(
            stream_id=stream_id,
            headers=[
                (b":method", b"GET"),
                (b":path", b"/"),
                (b":authority", b"www.google.com"),
                (b":scheme", b"https"),
                (b"user-agent", b"aioquic-client"),
            ],
        )
        client._quic.send_data(stream_id=stream_id, data=b"", end_stream=True)

        # 接收响应
        response = await client.receive()
        print("Received response:", response)


async def test_multiple_hosts():
    """
    测试多个支持QUIC的主机
    """
    # 已知支持HTTP/3 QUIC的主机列表
    test_hosts = [
        # ("quic.nginx.org", "/"),
        # ("www.google.com", "/"),
        ("halfrost.com", "/quic_start/")
        # ("facebook.com", "/"),  # 可能支持
    ]

    successful_connections = []

    for host, path in test_hosts:
        logger.info(f"\n{'=' * 60}")
        logger.info(f"测试主机: {host}")
        logger.info(f"{'=' * 60}")

        try:
            result = await test_quic_connection(host, path, timeout=15)
            if len(result) > 0:
                successful_connections.append((host, path, result))
                logger.info(f"✓ {host} 连接成功")
            else:
                logger.warning(f"✗ {host} 连接失败")

        except Exception as e:
            logger.error(f"✗ {host} 测试异常: {e}")

    # 总结报告
    print(f"\n{'=' * 60}")
    print("测试总结")
    print(f"{'=' * 60}")
    print(f"成功连接的主机: {len(successful_connections)}/{len(test_hosts)}")

    if len(successful_connections) > 0:
        print("\n成功的连接:")
        for host, path, result in successful_connections:
            for value in result:
                status = value.get('status_code', '未知')
                bytes_received = value.get('total_bytes', 0)
                time_taken = value.get('elapsed_time', 0)
                print(f"  {host}{path} - 状态:{status}, 大小:{bytes_received}字节, 时间:{time_taken:.2f}秒")
    else:
        print("没有成功的连接")
        print("\n可能的原因:")
        print("1. 网络连接问题")
        print("2. 防火墙阻止UDP流量")
        print("3. ISP不支持QUIC协议")
        print("4. 目标服务器不支持HTTP/3")


def main():
    """
    主函数 - 支持多种测试模式
    """
    parser = argparse.ArgumentParser(description="QUIC/HTTP3 客户端测试工具")
    parser.add_argument(
        "--host",
        type=str,
        default=None,
        help="测试指定主机 (例如: www.google.com)"
    )
    parser.add_argument(
        "--path",
        type=str,
        default="/",
        help="请求路径 (默认: /)"
    )
    parser.add_argument(
        "--test-all",
        action="store_true",
        help="测试多个已知的QUIC主机"
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=15,
        help="连接超时时间（秒，默认15）"
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="显示详细日志"
    )

    args = parser.parse_args()

    # 设置日志级别
    log_level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        level=log_level,
    )

    # 启用uvloop（如果可用）
    if uvloop is not None:
        uvloop.install()
        logger.info("使用uvloop事件循环")

    async def run_tests():
        if args.test_all:
            # 测试多个主机
            await test_multiple_hosts()
        elif args.host:
            # 测试指定主机
            result = await test_quic_connection(args.host, args.path, args.timeout)
            if len(result) <= 0:
                print(f"\n连接 {args.host} 失败")
                print("尝试使用 --test-all 参数测试其他已知的QUIC主机")
        else:
            # 默认测试Google
            logger.info("默认测试 www.google.com")
            logger.info("如果失败，请尝试:")
            logger.info("  python script.py --test-all          # 测试多个主机")
            logger.info("  python script.py --host cloudflare.com  # 测试Cloudflare")

            result = await test_quic_connection("www.google.com", "/", args.timeout)
            if len(result) <= 0:
                logger.info("\nGoogle连接失败，尝试Cloudflare...")
                result = await test_quic_connection("cloudflare.com", "/", args.timeout)

                if len(result) <= 0:
                    print("\n建议运行: python script.py --test-all")

    try:
        asyncio.run(run_tests())
    except KeyboardInterrupt:
        logger.info("用户中断程序")
    except Exception as e:
        logger.error(f"程序执行失败: {e}")
        logger.debug(f"详细错误: {traceback.format_exc()}")

if __name__ == "__main__":
    main()
