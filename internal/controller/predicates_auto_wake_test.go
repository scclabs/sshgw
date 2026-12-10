package controller

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/event"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
)

func TestSSHRouteWatchPredicateDetectsAutoWakeAnnotationChange(t *testing.T) {
	t.Parallel()

	p := sshRouteWatchPredicate()
	base := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "dev-1",
			Namespace:  "default",
			Generation: 1,
		},
	}
	withWake := base.DeepCopy()
	withWake.Annotations = map[string]string{"devbox.scclabs.dev/auto-wake": "true"}

	if !p.Update(event.UpdateEvent{ObjectOld: base, ObjectNew: withWake}) {
		t.Fatal("expected sshRouteWatchPredicate to accept Update when auto-wake annotation is added")
	}
	if p.Update(event.UpdateEvent{ObjectOld: withWake, ObjectNew: withWake.DeepCopy()}) {
		t.Fatal("expected sshRouteWatchPredicate to ignore Update when generation and auto-wake are unchanged")
	}
}
