package record

import (
	"context"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestInventory(t *testing.T) {
	start := time.Date(2026, 12, 30, 12, 0, 0, 500, time.UTC)
	meta := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Namespace: "shop", Name: name} }
	deploy := func(name string, replicas int32, host bool) *appsv1.Deployment {
		return &appsv1.Deployment{ObjectMeta: meta(name), Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{HostNetwork: host}},
		}}
	}
	cron := func(name string, last time.Time, suspend bool) *batchv1.CronJob {
		return &batchv1.CronJob{ObjectMeta: meta(name),
			Spec:   batchv1.CronJobSpec{Schedule: "0 * * * *", Suspend: &suspend},
			Status: batchv1.CronJobStatus{LastScheduleTime: &metav1.Time{Time: last}}}
	}
	cs := fake.NewClientset(
		deploy("web", 2, false), deploy("off", 0, false), deploy("host", 1, true),
		cron("ran", start.Truncate(time.Second), false),
		cron("missed", start.Add(-time.Hour), false),
		cron("suspended", start.Add(-time.Hour), true),
	)
	cs.PrependReactor("list", "statefulsets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "statefulsets"}, "", nil)
	})
	got, err := Inventory(context.Background(), cs, []string{"shop"}, start)
	if err == nil {
		t.Error("the forbidden kind should be reported")
	}
	ran := map[string]bool{}
	for _, w := range got {
		ran[w.Name] = w.Ran
	}
	if len(got) != 3 || !ran["ran"] || ran["missed"] {
		t.Errorf("inventory = %+v, want missed, ran (Ran) and web", got)
	}
}

func TestConvertKeepsDNSNames(t *testing.T) {
	src := hubblePod("shop", "pay-1", "pay", "Deployment", "k8s:app=pay")
	hf := tcpFlow(src, hubblePod("", "", "", "", "reserved:world"), "10.0.0.1", "203.0.113.10", 443, syn)
	hf.DestinationNames = []string{"API.example.com.", "api.example.com"}
	f, reason := ConvertHubble(hf, false)
	if reason != SkipNone || len(f.Dst.Names) != 1 || f.Dst.Names[0] != "api.example.com" {
		t.Errorf("names = %v (skipped: %q)", f.Dst.Names, reason)
	}
}
