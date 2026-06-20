package dissector

import (
	"testing"

	"github.com/loudmumble/lamprey/pkg/capture"
)

func benchPackets(n int) []*capture.ParsedPacket {
	pkts := make([]*capture.ParsedPacket, n)
	for i := range pkts {
		pkts[i] = makeHTTPPacket(80 + i%4)
	}
	return pkts
}

func BenchmarkDissectManySerial(b *testing.B) {
	pkts := benchPackets(5000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		NewProtocolDissector(true).DissectMany(pkts)
	}
}

func BenchmarkDissectManyConcurrent(b *testing.B) {
	pkts := benchPackets(5000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		NewProtocolDissector(true).DissectManyConcurrent(pkts, 0)
	}
}
