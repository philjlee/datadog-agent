// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

package logssourceimpl

import (
	"strings"
	"sync/atomic"

	pkgconfigmodel "github.com/DataDog/datadog-agent/pkg/config/model"
	"github.com/DataDog/datadog-agent/pkg/logs/message"
)

// sourceSamplingRates holds per-severity sampling rates for a single log source.
// Rates are in [0.0, 1.0]: 0.0 drops all, 1.0 forwards all.
type sourceSamplingRates struct {
	warn  float64
	info  float64
	debug float64
}

// logSampler applies per-source, per-severity deterministic sampling to log
// messages before they are forwarded to the observer. The algorithm mirrors
// observer/impl/agent_logs.go: modulo counters ensure an even distribution
// (not random).
type logSampler struct {
	kubelet    sourceSamplingRates
	containers sourceSamplingRates

	// Atomic counters per (source, severity bucket).
	kubeletWarn    uint64
	kubeletInfo    uint64
	kubeletDebug   uint64
	containerWarn  uint64
	containerInfo  uint64
	containerDebug uint64
}

// newLogSampler constructs a logSampler from the provided per-source rates.
func newLogSampler(kubelet, containers sourceSamplingRates) *logSampler {
	return &logSampler{kubelet: kubelet, containers: containers}
}

// newLogSamplerFromConfig reads anomaly_detection.logs.kubelet.* and
// anomaly_detection.logs.containers.* from the agent config and returns a
// logSampler ready for use. A nil sampler (all messages forwarded) is returned
// only if both kubelet and containers sources are disabled.
func newLogSamplerFromConfig(cfg pkgconfigmodel.Reader) *logSampler {
	kubelet := sourceSamplingRates{
		warn:  cfg.GetFloat64("anomaly_detection.logs.kubelet.sample_rate_warn"),
		info:  cfg.GetFloat64("anomaly_detection.logs.kubelet.sample_rate_info"),
		debug: cfg.GetFloat64("anomaly_detection.logs.kubelet.sample_rate_debug"),
	}
	containers := sourceSamplingRates{
		warn:  cfg.GetFloat64("anomaly_detection.logs.containers.sample_rate_warn"),
		info:  cfg.GetFloat64("anomaly_detection.logs.containers.sample_rate_info"),
		debug: cfg.GetFloat64("anomaly_detection.logs.containers.sample_rate_debug"),
	}
	return newLogSampler(kubelet, containers)
}

// ShouldForward returns true if the message should be forwarded to the observer.
// Source is detected via the "source:kubelet" tag injected by kubelet_source.go;
// everything else is treated as a container log.
func (s *logSampler) ShouldForward(msg *message.Message) bool {
	if isKubeletMessage(msg) {
		return s.shouldForwardSource(msg.GetStatus(), s.kubelet,
			&s.kubeletWarn, &s.kubeletInfo, &s.kubeletDebug)
	}
	return s.shouldForwardSource(msg.GetStatus(), s.containers,
		&s.containerWarn, &s.containerInfo, &s.containerDebug)
}

func (s *logSampler) shouldForwardSource(status string, rates sourceSamplingRates, warnN, infoN, debugN *uint64) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "warn", "warning", "error", "critical", "fatal", "alert", "emergency":
		return logSamplePass(rates.warn, atomic.AddUint64(warnN, 1))
	case "info":
		return logSamplePass(rates.info, atomic.AddUint64(infoN, 1))
	default: // debug, trace, unknown
		return logSamplePass(rates.debug, atomic.AddUint64(debugN, 1))
	}
}

// isKubeletMessage reports whether msg originates from the kubelet journald source.
// Kubelet messages always carry the "source:kubelet" tag set by kubelet_source.go.
func isKubeletMessage(msg *message.Message) bool {
	for _, t := range msg.Tags() {
		if t == "source:kubelet" {
			return true
		}
	}
	return false
}

// logSamplePass returns true at approximately rate (0.0–1.0) of calls, using a
// deterministic modulo counter so the sampling distribution is even.
func logSamplePass(rate float64, n uint64) bool {
	if rate <= 0 {
		return false
	}
	if rate >= 1 {
		return true
	}
	const denom = 1000
	threshold := uint64(rate * denom)
	if threshold == 0 {
		threshold = 1
	}
	return (n % denom) < threshold
}
