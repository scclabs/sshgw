/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

const (
	metricLabelGateway = "gateway"
	metricLabelStatus  = "status"

	routeStatusAccepted   = "accepted"
	routeStatusUnresolved = "unresolved"
	routeStatusRejected   = "rejected"
)

var (
	sshgwRoutesTotal = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sshgw_routes_total",
			Help: "Number of SSHRoutes attached to an SSHGateway by status.",
		},
		[]string{metricLabelGateway, metricLabelStatus},
	)

	sshgwGatewayRoutes = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sshgw_gateway_routes",
			Help: "Number of active proxy routes rendered for an SSHGateway.",
		},
		[]string{metricLabelGateway},
	)

	sshgwGatewayReady = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sshgw_gateway_ready",
			Help: "Whether the SSHGateway data plane has at least one available replica (1) or not (0).",
		},
		[]string{metricLabelGateway},
	)

	sshgwGatewayConfigBytes = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sshgw_gateway_config_bytes",
			Help: "Total rendered byte size of the gateway route configuration across all shards for an SSHGateway.",
		},
		[]string{metricLabelGateway},
	)

	sshgwGatewayConfigShards = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sshgw_gateway_config_shards",
			Help: "Number of ConfigMap shards storing the gateway route configuration for an SSHGateway.",
		},
		[]string{metricLabelGateway},
	)

	sshgwGatewayPlanDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "sshgw_gateway_plan_duration_seconds",
			Help:    "Duration in seconds of planning an SSHGateway routing table.",
			Buckets: prometheus.DefBuckets,
		},
		[]string{metricLabelGateway},
	)
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		sshgwRoutesTotal,
		sshgwGatewayRoutes,
		sshgwGatewayReady,
		sshgwGatewayConfigBytes,
		sshgwGatewayConfigShards,
		sshgwGatewayPlanDuration,
	)
}

func observeGatewayPlan(
	gateway string,
	planDuration time.Duration,
	accepted, unresolved, rejected, routes, shards int,
	configBytes int64,
	ready bool,
) {
	sshgwGatewayPlanDuration.WithLabelValues(gateway).Observe(planDuration.Seconds())
	sshgwRoutesTotal.WithLabelValues(gateway, routeStatusAccepted).Set(float64(accepted))
	sshgwRoutesTotal.WithLabelValues(gateway, routeStatusUnresolved).Set(float64(unresolved))
	sshgwRoutesTotal.WithLabelValues(gateway, routeStatusRejected).Set(float64(rejected))
	sshgwGatewayRoutes.WithLabelValues(gateway).Set(float64(routes))
	sshgwGatewayConfigShards.WithLabelValues(gateway).Set(float64(shards))
	sshgwGatewayConfigBytes.WithLabelValues(gateway).Set(float64(configBytes))
	if ready {
		sshgwGatewayReady.WithLabelValues(gateway).Set(1)
	} else {
		sshgwGatewayReady.WithLabelValues(gateway).Set(0)
	}
}

func observeGatewayRejected(gateway string) {
	sshgwRoutesTotal.WithLabelValues(gateway, routeStatusAccepted).Set(0)
	sshgwRoutesTotal.WithLabelValues(gateway, routeStatusUnresolved).Set(0)
	sshgwRoutesTotal.WithLabelValues(gateway, routeStatusRejected).Set(0)
	sshgwGatewayRoutes.WithLabelValues(gateway).Set(0)
	sshgwGatewayConfigShards.WithLabelValues(gateway).Set(0)
	sshgwGatewayConfigBytes.WithLabelValues(gateway).Set(0)
	sshgwGatewayReady.WithLabelValues(gateway).Set(0)
}

func clearGatewayMetrics(gateway string) {
	match := prometheus.Labels{metricLabelGateway: gateway}
	sshgwRoutesTotal.DeletePartialMatch(match)
	sshgwGatewayRoutes.DeletePartialMatch(match)
	sshgwGatewayReady.DeletePartialMatch(match)
	sshgwGatewayConfigBytes.DeletePartialMatch(match)
	sshgwGatewayConfigShards.DeletePartialMatch(match)
	sshgwGatewayPlanDuration.DeletePartialMatch(match)
}
