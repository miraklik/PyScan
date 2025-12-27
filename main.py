#!/usr/bin/env python3
import socket
import sys
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import json

class BannerGrabber:
    """Класс для извлечения баннеров с открытых портов"""
    PROBES = {
        21: b'',  
        22: b'',  
        25: b'EHLO test\r\n',  
        80: b'HEAD / HTTP/1.0\r\n\r\n',  
        110: b'',  
        143: b'',  
        443: b'HEAD / HTTP/1.0\r\n\r\n',  
        3306: b'',  
        3389: b'',  
        5432: b'',  
        6379: b'PING\r\n',  
        8080: b'HEAD / HTTP/1.0\r\n\r\n',  
        8443: b'HEAD / HTTP/1.0\r\n\r\n',  
    }
    
    def __init__(self, target, timeout=3, max_workers=10):
        self.target = target
        self.timeout = timeout
        self.max_workers = max_workers
        self.results = []
        self.target_ip = None
    
    def resolve_target(self):
        """Резолвим хост в IP"""
        try:
            self.target_ip = socket.gethostbyname(self.target)
            return self.target_ip
        except socket.gaierror:
            print(f"[-] Не удалось резолвить хост: {self.target}")
            sys.exit(1)
    
    def grab_banner(self, port, use_ssl=False):
        """Получаем баннер с конкретного порта"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((self.target_ip, port))
            
            if use_ssl or port in [443, 8443, 993, 995]:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                sock = context.wrap_socket(sock, server_hostname=self.target)
            
            probe = self.PROBES.get(port, b'')
            if probe:
                sock.send(probe)
            
            banner = sock.recv(4096).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            if banner:
                return {
                    'port': port,
                    'banner': banner,
                    'ssl': use_ssl or port in [443, 8443, 993, 995]
                }
            return None
            
        except socket.timeout:
            return None
        except socket.error:
            return None
        except Exception as e:
            return None
    
    def identify_service(self, banner):
        """Пытаемся идентифицировать сервис по баннеру"""
        banner_lower = banner.lower()
        
        identifiers = {
            'ssh': ['ssh', 'openssh'],
            'ftp': ['ftp', '220'],
            'smtp': ['smtp', 'postfix', 'sendmail', 'exim'],
            'http': ['http', 'apache', 'nginx', 'server:'],
            'mysql': ['mysql', 'mariadb'],
            'postgresql': ['postgresql', 'postgres'],
            'redis': ['redis', 'pong'],
            'mongodb': ['mongodb', 'mongo'],
            'pop3': ['pop3', '+ok'],
            'imap': ['imap', '* ok'],
        }
        
        for service, keywords in identifiers.items():
            if any(keyword in banner_lower for keyword in keywords):
                return service
        
        return 'unknown'
    
    def extract_version(self, banner):
        """Извлекаем версию из баннера"""
        import re
        patterns = [
            r'([a-zA-Z]+)[/\s]([\d.]+)',
            r'Version[:\s]+([\d.]+)',
            r'v([\d.]+)',
        ]
        
        for pattern in patterns:
            match = re.search(pattern, banner)
            if match:
                return match.group(0)
        
        return None
    
    def scan_port(self, port):
        """Проверяем порт и получаем баннер"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((self.target_ip, port))
            sock.close()
            
            if result == 0:
                banner_data = self.grab_banner(port)
                if banner_data:
                    service = self.identify_service(banner_data['banner'])
                    version = self.extract_version(banner_data['banner'])
                    
                    return {
                        'port': port,
                        'service': service,
                        'version': version,
                        'banner': banner_data['banner'][:200],
                        'ssl': banner_data['ssl']
                    }
            return None
        except:
            return None
    
    def scan_common_ports(self):
        """Сканируем популярные порты"""
        common_ports = [
            21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 
            3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017
        ]
        
        if not self.target_ip:
            self.resolve_target()
        
        print(f"\n[*] Banner Grabbing: {self.target} ({self.target_ip})")
        print(f"[*] Сканируем {len(common_ports)} портов")
        print(f"[*] Время начала: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self.scan_port, port): port 
                      for port in common_ports}
            
            for future in as_completed(futures):
                result = future.result()
                if result:
                    self.results.append(result)
                    ssl_tag = "[SSL]" if result['ssl'] else ""
                    version_tag = f"v{result['version']}" if result['version'] else ""
                    print(f"[+] {result['port']:<6} {result['service']:<12} {version_tag:<15} {ssl_tag}")
        
        self.print_summary()
    
    def scan_custom_ports(self, ports):
        """Сканируем указанные порты"""
        if not self.target_ip:
            self.resolve_target()
        
        print(f"\n[*] Banner Grabbing: {self.target} ({self.target_ip})")
        print(f"[*] Портов для сканирования: {len(ports)}")
        print(f"[*] Время начала: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self.scan_port, port): port 
                      for port in ports}
            
            for future in as_completed(futures):
                result = future.result()
                if result:
                    self.results.append(result)
                    ssl_tag = "[SSL]" if result['ssl'] else ""
                    version_tag = f"v{result['version']}" if result['version'] else ""
                    print(f"[+] {result['port']:<6} {result['service']:<12} {version_tag:<15} {ssl_tag}")
        
        self.print_summary()
    
    def print_summary(self):
        """Выводим детальную информацию"""
        print(f"\n{'='*70}")
        print(f"[*] Сканирование завершено: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"[*] Найдено сервисов: {len(self.results)}")
        print(f"{'='*70}\n")
        
        if self.results:
            for result in sorted(self.results, key=lambda x: x['port']):
                print(f"\n[Порт {result['port']}] - {result['service'].upper()}")
                if result['version']:
                    print(f"  Версия: {result['version']}")
                if result['ssl']:
                    print(f"  SSL/TLS: Да")
                print(f"  Баннер:")
                for line in result['banner'].split('\n')[:5]:
                    if line.strip():
                        print(f"    {line.strip()}")
                print("-" * 70)
    
    def export_to_json(self, filename="banner_results.json"):
        """Экспортируем результаты в JSON"""
        output = {
            "scan_info": {
                "target": self.target,
                "target_ip": self.target_ip,
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "total_services": len(self.results)
            },
            "services": sorted(self.results, key=lambda x: x['port'])
        }
        
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2, ensure_ascii=False)
        
        print(f"\n[*] Результаты сохранены в {filename}")


def main():
    if len(sys.argv) < 2:
        print("Использование:")
        print(f"  {sys.argv[0]} <target> [опции]")
        print("\nОпции:")
        print("  --ports PORT1,PORT2,...  - сканировать конкретные порты")
        print("  --json                   - сохранить результаты в JSON")
        print("\nПримеры:")
        print(f"  {sys.argv[0]} scanme.nmap.org")
        print(f"  {sys.argv[0]} 192.168.1.1 --json")
        print(f"  {sys.argv[0]} example.com --ports 80,443,8080")
        print("\nВНИМАНИЕ: Banner grabbing может быть обнаружен IDS/IPS!")
        sys.exit(1)
    
    target = sys.argv[1]
    save_json = '--json' in sys.argv
    
    custom_ports = None
    if '--ports' in sys.argv:
        idx = sys.argv.index('--ports')
        if idx + 1 < len(sys.argv):
            try:
                custom_ports = [int(p.strip()) for p in sys.argv[idx + 1].split(',')]
            except ValueError:
                print("[-] Неверный формат портов. Используйте: --ports 80,443,8080")
                sys.exit(1)
    
    grabber = BannerGrabber(target, timeout=3, max_workers=10)
    
    try:
        if custom_ports:
            grabber.scan_custom_ports(custom_ports)
        else:
            grabber.scan_common_ports()
        
        if save_json:
            grabber.export_to_json()
            
    except KeyboardInterrupt:
        print("\n\n[!] Сканирование прервано пользователем")
        grabber.print_summary()
        if save_json:
            grabber.export_to_json()
        sys.exit(0)


if __name__ == "__main__":
    main()