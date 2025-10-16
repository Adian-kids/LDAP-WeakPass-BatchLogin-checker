import time
import socket
from ldap3 import Server, Connection, ALL
from ldap3.core.exceptions import LDAPSocketOpenError, LDAPOperationResult
from concurrent.futures import ThreadPoolExecutor

def test_ldap_login(host, port, username, password, timeout=10):
    """测试LDAP服务器登录凭据是否有效（修复socket超时错误）"""
    result = {
        'host': host,
        'port': port,
        'username': username,
        'password': '******',
        'login_success': False,
        'message': '',
        'ip': ''
    }
    
    try:
        # 解析主机IP
        try:
            ip = socket.gethostbyname(host)
            result['ip'] = ip
        except socket.gaierror:
            result['message'] = "主机名解析失败"
            return result
        
        # 构建服务器连接信息（通过参数设置超时，无需手动操作socket）
        use_ssl = (port == 636)
        server = Server(
            ip,
            port=port,
            use_ssl=use_ssl,
            get_info=ALL,
            connect_timeout=timeout  # 服务器连接超时
        )
        
        # 尝试连接并绑定（登录），通过参数设置接收超时
        conn = Connection(
            server,
            user=username,
            password=password,
            auto_bind=False,
            receive_timeout=timeout  # 数据接收超时
        )
        
        # 移除手动设置socket超时的代码（避免访问未初始化的socket）
        bind_result = conn.bind()
        
        if bind_result:
            result['login_success'] = True
            result['message'] = f"登录成功 (IP: {ip})"
            result['server_info'] = f"{server.info.naming_contexts[0]}" if server.info.naming_contexts else "未知LDAP结构"
        else:
            result['message'] = f"登录失败：凭据无效 (IP: {ip})"
            
        if conn.bound:
            conn.unbind()
            
    except LDAPSocketOpenError:
        result['message'] = f"连接失败：无法建立TCP连接 (IP: {ip})"
    except LDAPOperationResult as e:
        result['message'] = f"登录失败：{str(e)} (IP: {ip})"
    except socket.timeout:
        result['message'] = f"超时：超过{timeout}秒未响应 (IP: {ip})"
    except Exception as e:
        result['message'] = f"检测出错：{str(e)} (IP: {ip if 'ip' in result else '未知'})"
        
    return result

def batch_check(targets, max_threads=10):
    """批量检测LDAP登录凭据"""
    results = []
    
    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = [executor.submit(
            test_ldap_login, 
            host, port, username, password, timeout=10
        ) for host, port, username, password in targets]
        
        for future in futures:
            results.append(future.result())
    
    return results

def load_targets_from_file(filename):
    """从文件加载目标列表（格式：IP:port username password）"""
    targets = []
    
    try:
        with open(filename, 'r') as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                
                parts = line.split(maxsplit=2)
                if len(parts) != 3:
                    print(f"忽略无效格式（行{line_num}）：{line}，正确格式应为 'IP:port username password'")
                    continue
                
                host_port, username, password = parts
                
                if ':' in host_port:
                    host, port_str = host_port.split(':', 1)
                    try:
                        port = int(port_str)
                        if 1 <= port <= 65535:
                            targets.append((host.strip(), port, username.strip(), password.strip()))
                        else:
                            print(f"忽略无效端口（行{line_num}）：端口必须在1-65535之间")
                    except ValueError:
                        print(f"忽略无效端口（行{line_num}）：{port_str}不是数字")
                else:
                    print(f"忽略无效格式（行{line_num}）：{host_port}，需为'IP:port'格式")
        
        print(f"从文件加载了{len(targets)}个有效目标")
        return targets
        
    except FileNotFoundError:
        print(f"错误：目标文件 '{filename}' 不存在")
        return []
    except Exception as e:
        print(f"加载目标失败：{str(e)}")
        return []

def print_results(results):
    """打印检测结果"""
    print("\n" + "="*80)
    print(f"LDAP登录检测结果（共{len(results)}个目标）")
    print("="*80)
    
    results_sorted = sorted(results, key=lambda x: not x['login_success'])
    
    for idx, res in enumerate(results_sorted, 1):
        status = "✅ 登录成功" if res['login_success'] else "❌ 登录失败"
        print(f"{idx}. {res['host']}:{res['port']} - {status}")
        print(f"   用户名: {res['username']}")
        print(f"   密码: {res['password']}")
        print(f"   信息: {res['message']}")
        if 'server_info' in res and res['server_info']:
            print(f"   服务器信息: {res['server_info']}")
        print("-"*80)

def save_results(results, output_file="ldap_login_results.txt"):
    """保存结果到文件"""
    try:
        with open(output_file, 'w') as f:
            f.write(f"LDAP登录检测结果 - 生成时间：{time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("="*100 + "\n")
            
            for res in results:
                f.write(f"主机: {res['host']}:{res['port']}\n")
                f.write(f"IP: {res['ip'] or '未知'}\n")
                f.write(f"用户名: {res['username']}\n")
                f.write(f"密码: {res['password']}\n")
                f.write(f"登录状态: {'成功' if res['login_success'] else '失败'}\n")
                f.write(f"信息: {res['message']}\n")
                if 'server_info' in res and res['server_info']:
                    f.write(f"服务器信息: {res['server_info']}\n")
                f.write("="*100 + "\n")
        
        print(f"\n结果已保存到：{output_file}")
    except Exception as e:
        print(f"保存结果失败：{str(e)}")

if __name__ == "__main__":
    TARGET_FILE = "ldap_targets.txt"
    MAX_THREADS = 5
    
    print("===== LDAP批量登录检测工具 =====")
    print(f"目标文件: {TARGET_FILE}")
    print(f"并发线程: {MAX_THREADS}")
    print("=================================")
    
    targets = load_targets_from_file(TARGET_FILE)
    
    if not targets:
        print("没有可检测的目标，程序退出")
        exit(1)
    
    print("\n开始检测...")
    start_time = time.time()
    results = batch_check(targets, max_threads=MAX_THREADS)
    end_time = time.time()
    
    print_results(results)
    print(f"\n检测完成，耗时：{end_time - start_time:.2f}秒")
    save_results(results)
    
