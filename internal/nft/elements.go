package nft

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"net/netip"
	"sort"

	"github.com/google/nftables"
)

type ElementsResult struct {
	Elements       []nftables.SetElement
	AddrCount      *big.Int
	UniquePrefixes int
	IntervalCount  int
}

func BuildElements(prefixes []netip.Prefix) (ElementsResult, error) {
	if len(prefixes) == 0 {
		return ElementsResult{Elements: nil, AddrCount: big.NewInt(0), UniquePrefixes: 0, IntervalCount: 0}, nil
	}

	type interval struct {
		start netip.Addr
		end   netip.Addr
	}

	intervals := make([]interval, 0, len(prefixes))
	seen := make(map[netip.Prefix]struct{}, len(prefixes))
	for _, prefix := range prefixes {
		masked := prefix.Masked()
		if _, ok := seen[masked]; ok {
			continue
		}
		seen[masked] = struct{}{}
		start := masked.Addr()
		end, err := lastAddress(masked)
		if err != nil {
			return ElementsResult{}, err
		}
		intervals = append(intervals, interval{start: start, end: end})
	}

	if len(intervals) == 0 {
		return ElementsResult{Elements: nil, AddrCount: big.NewInt(0), UniquePrefixes: 0, IntervalCount: 0}, nil
	}

	sort.Slice(intervals, func(i, j int) bool {
		if intervals[i].start == intervals[j].start {
			return intervals[i].end.Less(intervals[j].end)
		}
		return intervals[i].start.Less(intervals[j].start)
	})

	merged := make([]interval, 0, len(intervals))
	for _, iv := range intervals {
		if len(merged) == 0 {
			merged = append(merged, iv)
			continue
		}
		last := &merged[len(merged)-1]
		if !last.end.Less(iv.start) {
			if last.end.Less(iv.end) {
				last.end = iv.end
			}
			continue
		}
		merged = append(merged, iv)
	}

	elems := make([]nftables.SetElement, 0, len(merged)*2)
	total := big.NewInt(0)
	for _, iv := range merged {
		startKey := iv.start.AsSlice()
		endKey := iv.end.AsSlice()
		elems = append(elems, nftables.SetElement{Key: append([]byte(nil), startKey...)})
		elems = append(elems, nftables.SetElement{Key: append([]byte(nil), endKey...), IntervalEnd: true})

		total.Add(total, addressRangeCount(iv.start, iv.end))
	}

	return ElementsResult{
		Elements:       elems,
		AddrCount:      total,
		UniquePrefixes: len(intervals),
		IntervalCount:  len(merged),
	}, nil
}

func lastAddress(prefix netip.Prefix) (netip.Addr, error) {
	masked := prefix.Masked().Addr()
	bits := prefix.Bits()
	if bits < 0 {
		return netip.Addr{}, fmt.Errorf("invalid prefix bits for %s", prefix.String())
	}
	if masked.Is4() {
		hostBits := 32 - bits
		base := binary.BigEndian.Uint32(masked.AsSlice())
		var mask uint32
		if hostBits == 32 {
			mask = ^uint32(0)
		} else if hostBits == 0 {
			mask = 0
		} else {
			mask = (1 << hostBits) - 1
		}
		val := base | mask
		buf := make([]byte, 4)
		binary.BigEndian.PutUint32(buf, val)
		var arr [4]byte
		copy(arr[:], buf)
		return netip.AddrFrom4(arr), nil
	}

	hostBits := 128 - bits
	baseBytes := masked.AsSlice()
	if len(baseBytes) != 16 {
		return netip.Addr{}, fmt.Errorf("unexpected ipv6 length for %s", prefix.String())
	}
	baseInt := new(big.Int).SetBytes(baseBytes)
	if hostBits > 0 {
		addend := new(big.Int).Lsh(big.NewInt(1), uint(hostBits))
		addend.Sub(addend, big.NewInt(1))
		baseInt.Add(baseInt, addend)
	}
	endBytes := baseInt.Bytes()
	if len(endBytes) > 16 {
		return netip.Addr{}, fmt.Errorf("computed end exceeds ipv6 range for %s", prefix)
	}
	padded := make([]byte, 16)
	copy(padded[16-len(endBytes):], endBytes)
	var arr [16]byte
	copy(arr[:], padded)
	addr := netip.AddrFrom16(arr)
	return addr, nil
}

func addressRangeCount(start, end netip.Addr) *big.Int {
	if start == end {
		return big.NewInt(1)
	}
	if end.Less(start) {
		return big.NewInt(0)
	}
	startInt := new(big.Int).SetBytes(start.AsSlice())
	endInt := new(big.Int).SetBytes(end.AsSlice())
	diff := new(big.Int).Sub(endInt, startInt)
	diff.Add(diff, big.NewInt(1))
	return diff
}
