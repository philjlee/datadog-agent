// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

// Package metrics provides the serverless metric agent for collecting and forwarding metrics.
package metrics

import (
	"context"
	"time"

	"github.com/DataDog/datadog-agent/pkg/aggregator"
	"github.com/DataDog/datadog-agent/pkg/metrics"
	"github.com/DataDog/datadog-agent/pkg/util/log"
)

// Tags bundles the three tag sets the ServerlessMetricAgent applies, one per
// Add*Metric helper. Each slice is in DogStatsD wire format: one
// `"key:value"` string per dimension. Any field may be nil if the caller
// doesn't intend to emit that kind of metric.
type Tags struct {
	Metric              []string // applied by AddLegacyEnhancedMetric
	EnhancedMetric      []string // applied by AddEnhancedMetric
	EnhancedUsageMetric []string // applied by AddEnhancedUsageMetric (includes high-cardinality instance tag)
}

// ServerlessMetricAgent submits serverless metric samples to the Fx-provided
// demultiplexer using the tag sets supplied at construction. Lifecycle is
// owned by Fx.
type ServerlessMetricAgent struct {
	Demux aggregator.Demultiplexer
	tags  Tags
}

// New constructs a ServerlessMetricAgent.
func New(demux aggregator.Demultiplexer, tags Tags) *ServerlessMetricAgent {
	return &ServerlessMetricAgent{Demux: demux, tags: tags}
}

// Stop waits for the demultiplexer to drain any samples enqueued via
// Add*Metric so they aren't lost when the surrounding Fx OnStop hook
// subsequently invokes AgentDemultiplexer.Stop. Mirrors
// serverlessTraceAgent.Stop's WaitForStopped call. No-op when the agent
// or its demultiplexer is nil, or the demultiplexer does not expose
// WaitForPendingSamples. The interface assertion (rather than a
// concrete *aggregator.AgentDemultiplexer assertion) is required because
// Fx provides a wrapper struct embedding *AgentDemultiplexer; embedded
// method promotion lets the wrapper satisfy this interface.
func (c *ServerlessMetricAgent) Stop(ctx context.Context) error {
	if c == nil || c.Demux == nil {
		return nil
	}
	waiter, ok := c.Demux.(interface {
		WaitForPendingSamples(context.Context) error
	})
	if !ok {
		log.Warnf("ServerlessMetricAgent.Stop: demultiplexer type %T does not implement WaitForPendingSamples; skipping drain", c.Demux)
		return nil
	}
	return waiter.WaitForPendingSamples(ctx)
}

// ServerlessFlusher is the subset of the DogStatsD server interface used by
// Shutdown to drain in-flight worker batchers before the demux drains. The
// concrete implementation is dogstatsdServer.Component.ServerlessFlush, which
// calls aggregator.ForceFlushToSerializer and blocks unboundedly on the
// flush channel — Shutdown wraps it with an external timer so a stuck flush
// can't eat the whole shutdown grace window.
type ServerlessFlusher interface {
	ServerlessFlush(time.Duration)
}

// Shutdown drains the serverless metrics pipeline in two phases.
//
// IMPORTANT: Shutdown is only safe to call when the process is about to exit.
// It leaks goroutines on timeout (phase 1), and Stop (phase 2) blocks new
// samples from reaching the demultiplexer. Do not call Shutdown in any context
// where the agent is expected to continue running afterward.
//
//  1. flusher.ServerlessFlush(0): drain DogStatsD worker batchers into the
//     aggregator. Run in a goroutine and bounded by flushTimeout via an
//     external timer — the underlying ForceFlushToSerializer call has no
//     internal deadline. On overrun, the goroutine is leaked (it cannot
//     be cancelled) but Shutdown returns so the rest of the shutdown
//     sequence can proceed; the process is exiting anyway.
//
//  2. agent.Stop(ctx) with drainTimeout: wait for the time-sampler workers
//     to drain every sample queued during phase 1 (and earlier shutdown
//     phases) so the subsequent Fx OnStop demux.Stop(true) sees an empty
//     channel.
//
// Both phases are best-effort: failures are logged and shutdown continues.
// nil agent and nil flusher are treated as no-ops so callers can wire this
// in unconditionally regardless of API-key gating.
func Shutdown(agent *ServerlessMetricAgent, flusher ServerlessFlusher, flushTimeout, drainTimeout time.Duration) {
	if flusher != nil {
		done := make(chan struct{})
		go func() {
			defer close(done)
			flusher.ServerlessFlush(0)
		}()
		select {
		case <-done:
		case <-time.After(flushTimeout):
			log.Warnf("dogstatsd ServerlessFlush exceeded %v; continuing shutdown, final batcher samples may be dropped", flushTimeout)
		}
	}

	if agent != nil {
		ctx, cancel := context.WithTimeout(context.Background(), drainTimeout)
		defer cancel()
		if err := agent.Stop(ctx); err != nil {
			pending := -1
			if counter, ok := agent.Demux.(interface{ PendingSampleCount() int }); ok {
				pending = counter.PendingSampleCount()
			}
			log.Warnf("metric agent drain timed out with %d samples still pending, they may be dropped: %v", pending, err)
		}
	}
}

// AddLegacyEnhancedMetric reports a metric value to the intake with all tags.
// This method should be removed in a future major serverless-init release.
// optional tags supplied as `key:value` strings through extraTags.
func (c *ServerlessMetricAgent) AddLegacyEnhancedMetric(name string, value float64, metricSource metrics.MetricSource, extraTags ...string) {
	c.sendMetricSample(name, value, metricSource, metrics.DistributionType, 0, c.tags.Metric, extraTags...)
}

// AddEnhancedMetric reports a metric value to the intake with the given timestamp and tags selected for enhanced metrics.
// optional tags supplied as `key:value` strings through extraTags.
func (c *ServerlessMetricAgent) AddEnhancedMetric(name string, value float64, metricSource metrics.MetricSource, timestamp float64, extraTags ...string) {
	c.sendMetricSample(name, value, metricSource, metrics.DistributionType, timestamp, c.tags.EnhancedMetric, extraTags...)
}

// AddEnhancedUsageMetric reports a metric value to the intake with the given timestamp and tags selected for enhanced usage metrics.
// optional tags supplied as `key:value` strings through extraTags.
func (c *ServerlessMetricAgent) AddEnhancedUsageMetric(name string, value float64, metricSource metrics.MetricSource, timestamp float64, extraTags ...string) {
	c.sendMetricSample(name, value, metricSource, metrics.GaugeType, timestamp, c.tags.EnhancedUsageMetric, extraTags...)
}

// sendMetricSample records a distribution metric sample using the agent's extra tags plus any
// optional tags supplied as `key:value` strings through extraTags.
func (c *ServerlessMetricAgent) sendMetricSample(name string, value float64, metricSource metrics.MetricSource, metricsType metrics.MetricType, timestamp float64, tags []string, extraTags ...string) {
	if c.Demux == nil {
		log.Debugf("Cannot add metric %s, the metric agent is not running", name)
		return
	}

	if timestamp == 0 {
		timestamp = float64(time.Now().UnixNano()) / float64(time.Second)
	}

	if len(extraTags) > 0 {
		tags = append(append([]string{}, tags...), extraTags...)
	}
	c.Demux.AggregateSample(metrics.MetricSample{
		Name:       name,
		Value:      value,
		Mtype:      metricsType,
		Tags:       tags,
		SampleRate: 1,
		Timestamp:  timestamp,
		Source:     metricSource,
	})
}
