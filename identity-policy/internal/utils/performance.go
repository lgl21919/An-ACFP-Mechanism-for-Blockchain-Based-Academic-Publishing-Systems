package utils

import (
	"fmt"
	"strings"
	"time"
)

// PerformanceStats performance statistics structure
type PerformanceStats struct {
	OperationName string        // Operation name
	TotalCount    int           // Total count
	SuccessCount  int           // Success count
	FailCount     int           // Failure count
	Durations     []time.Duration // Duration of each operation
	StartTime     time.Time     // Start time
	EndTime       time.Time     // End time
}

// NewPerformanceStats creates a new performance statistics object
func NewPerformanceStats(operationName string) *PerformanceStats {
	return &PerformanceStats{
		OperationName: operationName,
		TotalCount:    0,
		SuccessCount:  0,
		FailCount:     0,
		Durations:     make([]time.Duration, 0),
		StartTime:     time.Now(),
	}
}

// RecordSuccess records a successful operation
func (ps *PerformanceStats) RecordSuccess(duration time.Duration) {
	ps.TotalCount++
	ps.SuccessCount++
	ps.Durations = append(ps.Durations, duration)
}

// RecordFailure records a failed operation
func (ps *PerformanceStats) RecordFailure(duration time.Duration) {
	ps.TotalCount++
	ps.FailCount++
	ps.Durations = append(ps.Durations, duration)
}

// GetTotalDuration returns the total duration
func (ps *PerformanceStats) GetTotalDuration() time.Duration {
	if len(ps.Durations) == 0 {
		return 0
	}
	var total time.Duration
	for _, d := range ps.Durations {
		total += d
	}
	return total
}

// GetAverageDuration returns the average duration
func (ps *PerformanceStats) GetAverageDuration() time.Duration {
	if len(ps.Durations) == 0 {
		return 0
	}
	return ps.GetTotalDuration() / time.Duration(len(ps.Durations))
}

// GetMinDuration returns the minimum duration
func (ps *PerformanceStats) GetMinDuration() time.Duration {
	if len(ps.Durations) == 0 {
		return 0
	}
	min := ps.Durations[0]
	for _, d := range ps.Durations[1:] {
		if d < min {
			min = d
		}
	}
	return min
}

// GetMaxDuration returns the maximum duration
func (ps *PerformanceStats) GetMaxDuration() time.Duration {
	if len(ps.Durations) == 0 {
		return 0
	}
	max := ps.Durations[0]
	for _, d := range ps.Durations[1:] {
		if d > max {
			max = d
		}
	}
	return max
}

// GetSuccessRate returns the success rate (percentage)
func (ps *PerformanceStats) GetSuccessRate() float64 {
	if ps.TotalCount == 0 {
		return 0.0
	}
	return float64(ps.SuccessCount) / float64(ps.TotalCount) * 100.0
}

// Finish completes statistics and records the end time
func (ps *PerformanceStats) Finish() {
	ps.EndTime = time.Now()
}

// GetElapsedTime returns the total elapsed time
func (ps *PerformanceStats) GetElapsedTime() time.Duration {
	return ps.EndTime.Sub(ps.StartTime)
}

// PrintSummary prints a performance statistics summary
func (ps *PerformanceStats) PrintSummary() {
	ps.Finish()
	
	separator := strings.Repeat("=", 80)
	fmt.Println("\n" + separator)
	fmt.Printf("[%s] Performance Test Report\n", ps.OperationName)
	fmt.Println(separator)
	
	fmt.Printf("Total operations:  %d\n", ps.TotalCount)
	fmt.Printf("Success count:     %d\n", ps.SuccessCount)
	fmt.Printf("Failure count:     %d\n", ps.FailCount)
	fmt.Printf("Success rate:      %.2f%%\n", ps.GetSuccessRate())
	
	if len(ps.Durations) > 0 {
		fmt.Println("\nResponse time statistics:")
		fmt.Printf("  Total duration:  %v\n", ps.GetTotalDuration())
		fmt.Printf("  Average duration:%v\n", ps.GetAverageDuration())
		fmt.Printf("  Min duration:    %v\n", ps.GetMinDuration())
		fmt.Printf("  Max duration:    %v\n", ps.GetMaxDuration())
	}
	
	fmt.Printf("\nTotal elapsed time: %v\n", ps.GetElapsedTime())
	fmt.Println(separator)
}

// PrintDetailedReport prints a detailed performance report (including duration of each operation)
func (ps *PerformanceStats) PrintDetailedReport() {
	ps.PrintSummary()
	
	if len(ps.Durations) > 0 {
		fmt.Println("\nDetailed response time list:")
		for i, duration := range ps.Durations {
			status := "success"
			if i >= ps.SuccessCount {
				status = "failure"
			}
			fmt.Printf("  Operation %d: %v (%s)\n", i+1, duration, status)
		}
	}
}
