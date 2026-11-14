package edm_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/edm"
)

// BenchmarkScanExport measures the cost of the thing that runs in the path of a
// file being written. The agent's whole CPU budget is 2% of one core averaged
// (ARCHITECTURE.md §7), so a scan that takes seconds is not shippable however
// accurate it is.
func BenchmarkScanExport(b *testing.B) {
	ix, records := customersB(b, 5000)

	var export strings.Builder
	for i := 0; i < 5000; i++ {
		r := records[i]
		fmt.Fprintf(&export, "%s,%s,%s,%s\n", r[0], r[1], r[2], r[3])
	}
	text := export.String()

	b.SetBytes(int64(len(text)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ix.Scan(text, edm.DefaultMatchOptions())
	}
}

// BenchmarkScanOrdinaryProse is the common case: a file that matches nothing.
func BenchmarkScanOrdinaryProse(b *testing.B) {
	ix, _ := customersB(b, 5000)
	text := strings.Repeat(
		"The quarterly compliance summary is attached for your review and sign-off.\n", 3000)

	b.SetBytes(int64(len(text)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ix.Scan(text, edm.DefaultMatchOptions())
	}
}

func customersB(b *testing.B, rows int) (edm.Index, [][]string) {
	b.Helper()
	salt := make([]byte, edm.SaltBytes)
	for i := range salt {
		salt[i] = byte(i)
	}
	builder, err := edm.NewBuilder("customers",
		[]string{"name", "email", "mobile", "account"}, rows, salt)
	if err != nil {
		b.Fatal(err)
	}
	records := make([][]string, 0, rows)
	for i := 0; i < rows; i++ {
		row := []string{
			fmt.Sprintf("Priya Sharma %d", i),
			fmt.Sprintf("priya.sharma%d@acme-retail.in", i),
			fmt.Sprintf("98765%05d", i),
			fmt.Sprintf("5010023456%04d", i),
		}
		records = append(records, row)
		builder.AddRow(row)
	}
	return builder.Build(), records
}
