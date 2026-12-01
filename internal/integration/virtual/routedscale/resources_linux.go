//go:build linux

package main

import (
	"bytes"
	"errors"
	"os"
	"strconv"
	"time"
)

type resourceSnapshot struct {
	OffsetNanos        int64  `json:"offsetNanos"`
	CPUTotalTicks      uint64 `json:"cpuTotalTicks"`
	CPUIdleTicks       uint64 `json:"cpuIdleTicks"`
	CPUStealTicks      uint64 `json:"cpuStealTicks"`
	MemoryTotalKiB     uint64 `json:"memoryTotalKiB"`
	MemoryAvailableKiB uint64 `json:"memoryAvailableKiB"`
}

func readResources(boundary time.Time) (resourceSnapshot, error) {
	sample := resourceSnapshot{OffsetNanos: time.Since(boundary).Nanoseconds()}
	stat, err := os.ReadFile("/proc/stat")
	if err != nil {
		return sample, err
	}
	first, _, _ := bytes.Cut(stat, []byte{'\n'})
	fields := bytes.Fields(first)
	if len(fields) < 9 || string(fields[0]) != "cpu" {
		return sample, errors.New("missing CPU counters")
	}
	var ticks [8]uint64
	for i := range ticks {
		ticks[i], err = strconv.ParseUint(string(fields[i+1]), 10, 64)
		if err != nil {
			return sample, err
		}
		sample.CPUTotalTicks += ticks[i]
	}
	sample.CPUIdleTicks, sample.CPUStealTicks = ticks[3]+ticks[4], ticks[7]

	memory, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return sample, err
	}
	for line := range bytes.SplitSeq(memory, []byte{'\n'}) {
		parts := bytes.Fields(line)
		if len(parts) < 2 {
			continue
		}
		switch string(parts[0]) {
		case "MemTotal:":
			sample.MemoryTotalKiB, err = strconv.ParseUint(string(parts[1]), 10, 64)
		case "MemAvailable:":
			sample.MemoryAvailableKiB, err = strconv.ParseUint(string(parts[1]), 10, 64)
		default:
			continue
		}
		if err != nil {
			return sample, err
		}
	}
	if sample.MemoryTotalKiB == 0 || sample.MemoryAvailableKiB == 0 || sample.MemoryAvailableKiB > sample.MemoryTotalKiB {
		return sample, errors.New("invalid guest memory counters")
	}
	return sample, nil
}
