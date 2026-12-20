package kube

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func pod(phase corev1.PodPhase, ready corev1.ConditionStatus) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "relay-0"},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{
			Ports: []corev1.ContainerPort{{Name: "grpc", ContainerPort: 4245}, {Name: "metrics", ContainerPort: 9966}},
		}}},
		Status: corev1.PodStatus{Phase: phase},
	}
	if ready != "" {
		p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: ready}}
	}
	return p
}

func TestIsReady(t *testing.T) {
	deleting := pod(corev1.PodRunning, corev1.ConditionTrue)
	deleting.DeletionTimestamp = &metav1.Time{Time: time.Now()}
	for name, c := range map[string]struct {
		p    *corev1.Pod
		want bool
	}{
		"running and ready":   {pod(corev1.PodRunning, corev1.ConditionTrue), true},
		"running, not ready":  {pod(corev1.PodRunning, corev1.ConditionFalse), false},
		"running, no status":  {pod(corev1.PodRunning, ""), false},
		"pending":             {pod(corev1.PodPending, corev1.ConditionTrue), false},
		"terminating":         {deleting, false},
		"succeeded and ready": {pod(corev1.PodSucceeded, corev1.ConditionTrue), false},
	} {
		if got := isReady(c.p); got != c.want {
			t.Errorf("%s: isReady = %v, want %v", name, got, c.want)
		}
	}
}

func TestResolveTargetPort(t *testing.T) {
	p := pod(corev1.PodRunning, corev1.ConditionTrue)
	if got, err := resolveTargetPort(p, intstr.FromInt32(8080)); err != nil || got != 8080 {
		t.Errorf("numeric: got %d, %v", got, err)
	}
	if got, err := resolveTargetPort(p, intstr.FromString("metrics")); err != nil || got != 9966 {
		t.Errorf("named: got %d, %v", got, err)
	}
	if _, err := resolveTargetPort(p, intstr.FromString("http")); err == nil {
		t.Error("unknown port name should fail")
	}
}

func TestUnstructuredClean(t *testing.T) {
	obj := map[string]any{
		"kind":     "NetworkPolicy",
		"status":   map[string]any{"conditions": []any{}},
		"metadata": map[string]any{"name": "x", "managedFields": []any{map[string]any{}}},
		"spec":     map[string]any{},
	}
	unstructuredClean(obj)
	if _, ok := obj["status"]; ok {
		t.Error("status kept")
	}
	md := obj["metadata"].(map[string]any)
	if _, ok := md["managedFields"]; ok {
		t.Error("managedFields kept")
	}
	if md["name"] != "x" || obj["spec"] == nil {
		t.Error("removed more than status and managedFields")
	}
}
