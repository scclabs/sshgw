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
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
)

func emitNormalEvent(recorder events.EventRecorder, obj runtime.Object, reason, action, message string) {
	emitEvent(recorder, obj, corev1.EventTypeNormal, reason, action, message)
}

func emitWarningEvent(recorder events.EventRecorder, obj runtime.Object, reason, action, message string) {
	emitEvent(recorder, obj, corev1.EventTypeWarning, reason, action, message)
}

func emitEvent(recorder events.EventRecorder, obj runtime.Object, eventType, reason, action, message string) {
	if recorder == nil || obj == nil || reason == "" {
		return
	}
	if action == "" {
		action = eventActionReconcile
	}
	recorder.Eventf(obj, nil, eventType, reason, action, "%s", message)
}

func emitConditionTransitionEvents(recorder events.EventRecorder, obj runtime.Object, prev, curr []metav1.Condition) {
	if recorder == nil || obj == nil {
		return
	}
	for _, c := range curr {
		old := meta.FindStatusCondition(prev, c.Type)
		if old != nil && old.Status == c.Status && old.Reason == c.Reason {
			continue
		}
		if isWarningCondition(c) {
			emitWarningEvent(recorder, obj, c.Reason, c.Type, c.Message)
		} else {
			emitNormalEvent(recorder, obj, c.Reason, c.Type, c.Message)
		}
	}
}

// emitRouteConditionTransitionEvents emits events for SSHRoute parent condition
// transitions while suppressing initial happy-path Normal events to prevent API
// Event storms at scale. Warning events are always emitted on rejections,
// conflicts, or expiry, and Normal recovery events are emitted only when a
// condition recovers from a previously degraded/warning state.
func emitRouteConditionTransitionEvents(
	recorder events.EventRecorder,
	route *v1.SSHRoute,
	parentName string,
	prev, curr []metav1.Condition,
) {
	if recorder == nil || route == nil {
		return
	}
	for _, c := range curr {
		old := meta.FindStatusCondition(prev, c.Type)
		if old != nil && old.Status == c.Status && old.Reason == c.Reason {
			continue
		}
		msg := c.Message
		if parentName != "" {
			msg = fmt.Sprintf("gateway %s: %s", parentName, c.Message)
		}
		if isWarningCondition(c) {
			emitWarningEvent(recorder, route, c.Reason, c.Type, msg)
			continue
		}
		if old != nil && isWarningCondition(*old) {
			emitNormalEvent(recorder, route, c.Reason, c.Type, msg)
		}
	}
}

func isWarningCondition(c metav1.Condition) bool {
	if c.Type == v1.SSHConditionExpired {
		return c.Status == metav1.ConditionTrue
	}
	return c.Status != metav1.ConditionTrue
}
