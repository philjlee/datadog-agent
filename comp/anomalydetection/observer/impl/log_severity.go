// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

package observerimpl

import "strings"

// severityLevel maps a canonical severity name to a numeric rank.
// Higher rank = more severe. Unknown values map to rank 0 (lowest).
//
// Ordering: trace(1) < debug(2) < info(3) < warn(4) < error(5) < critical(6)
var severityRank = map[string]int{
	"trace":     1,
	"debug":     2,
	"info":      3,
	"warn":      4,
	"warning":   4,
	"error":     5,
	"critical":  6,
	"fatal":     6,
	"alert":     6,
	"emergency": 6,
}

// minSeverityRank returns the numeric rank for a min_severity config value.
// An empty string means "no minimum" (rank 0, all logs pass).
// Unrecognised non-empty values fall back to warn (rank 4) as a safe default.
func minSeverityRank(minSeverity string) int {
	norm := strings.ToLower(strings.TrimSpace(minSeverity))
	if norm == "" {
		return 0
	}
	if r, ok := severityRank[norm]; ok {
		return r
	}
	return severityRank["warn"]
}

// meetsMinSeverity reports whether status is at or above minSeverity.
// Both values are normalised to lowercase before comparison.
// An empty minSeverity passes all logs. Logs with an unrecognised status are
// treated as the lowest severity and are filtered out unless minSeverity is also
// empty or unrecognised.
func meetsMinSeverity(status, minSeverity string) bool {
	logRank, ok := severityRank[strings.ToLower(strings.TrimSpace(status))]
	if !ok {
		logRank = 0
	}
	return logRank >= minSeverityRank(minSeverity)
}
