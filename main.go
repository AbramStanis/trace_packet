package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type StatKey struct {
	Ipsrc   string
	SrcPort string
	Ipdst   string
}

type StatValue struct {
	Packets       uint64
	TotalBytes    uint64
	LastTimeStamp string
}

func analyzer(input chan gopacket.Packet, needLog bool) {
	// Локальная статистика для каждого IP-адреса
	ipStats := make(map[StatKey]*StatValue)
	//Таймер для вывода отчета
	ticker := time.NewTicker(5 * time.Second)
	var fileLog *os.File
	var err error
	//Нужно ли логирование
	if needLog {
		fileLog, err = os.Create("logs_short_packet.log")
		if err != nil {
			log.Fatal(err)
		}
		defer fileLog.Close()
	}

	for {
		select {
		case packet := <-input:
			//Достаем пакет из канала
			timeStampPacket := packet.Metadata().Timestamp
			ipLayer := packet.Layer(layers.LayerTypeIPv4)
			tcpLayer := packet.Layer(layers.LayerTypeTCP)
			if ipLayer != nil && tcpLayer != nil {

				ip, _ := ipLayer.(*layers.IPv4)
				tcp, _ := tcpLayer.(*layers.TCP)

				// Проверка служебных пакетов
				payloadLength := len(tcp.Payload)
				if payloadLength > 0 {
					key := StatKey{Ipsrc: ip.SrcIP.String(),
						SrcPort: tcp.SrcPort.String(),
						Ipdst:   ip.DstIP.String(),
					}
					if _, ok := ipStats[key]; !ok {
						ipStats[key] = &StatValue{Packets: 0, TotalBytes: 0, LastTimeStamp: timeStampPacket.String()}
					}

					ipStats[key].Packets++
					ipStats[key].TotalBytes += uint64(payloadLength)
					ipStats[key].LastTimeStamp = timeStampPacket.String()

				}
			}
		case <-ticker.C:
			//Время вышло, печатаем отчет
			fmt.Println("\n -- Топ активных IP за 5 сек --")
			for key, count := range ipStats {
				line := fmt.Sprintf("IPSrc: %s | SrcPort: %s | IPDst: %s | Packets: %d | Bytes: %d | LastTimeStamp: %s\n", key.Ipsrc, key.SrcPort, key.Ipdst, count.Packets, count.TotalBytes, count.LastTimeStamp)
				fmt.Println(line)
				if needLog && fileLog != nil {
					_, err := fileLog.WriteString(line)
					if err == nil {
						//Принудительно сбрасываем буфер ОС на диск
						fileLog.Sync()
					}
				}
			}

			for key := range ipStats {
				delete(ipStats, key)
			}

		}
	}

}

func main() {

	port := flag.String("port", "80", "TCP port to trace")
	inter1 := flag.String("interface", "lo", "Network interface to trace")
	needLog := flag.Bool("log", false, "Log packets to file")
	flag.Parse()
	// Создаем канал для передачи пакетов между горутинами
	packetChan := make(chan gopacket.Packet, 1000)

	// Open device
	handle, err := pcap.OpenLive(*inter1, 65536, true, pcap.BlockForever)
	if err != nil {
		log.Fatal(err)
	}
	defer handle.Close()

	// Set filter
	filter := fmt.Sprintf("tcp and port %s", *port)
	err = handle.SetBPFFilter(filter)
	if err != nil {
		log.Fatal(err)
	}
	// Запускаем горутину для анализа пакетов
	go analyzer(packetChan, *needLog)

	fmt.Println("Start capturing packets...")
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	for packet := range packetSource.Packets() {
		packetChan <- packet
	}
}
