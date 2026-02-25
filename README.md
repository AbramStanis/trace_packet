1. Установка зависомостей 

```bash
sudo apt update && sudo apt install -y build-essential libpcap-dev
```

2. Создание чистого проекта
```bash
mkdir trace_packet
cd trace_packet
```

3. Инициализируем модуль
```bash
go mod init trace/packet
```
4. Установка библиотеки
```bash
go get github.com/google/gopacket
go get github.com/google/gopacket/pcap
```

5. После этого выполните команду для проверки и очистки зависимостей:
```bash
go mod tidy
```

6. Для сборки выполните команду
```bash
go build -o tracer main.go
```


Использование утилиты с флагами:
  -interface string
        Network interface to trace (default "lo")
  -log
        Log packets to file (default false)
  -port string
        TCP port to trace (default "80")

Пример использования:

Мониторить порт 389 на интерфейсе enp0s3 и логировать пакеты в файл:
```bash
./tracer -port="389" -interface="enp0s3" -log=true
```


