package record

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	batchv1 "k8s.io/api/batch/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Inventory lists the workloads deployed in the namespaces (all if empty)
// that policies could affect: not scaled to zero, not suspended, not on the
// host network. start is when the recording began, to tell which CronJobs
// ran since. Kinds that can't be listed are left out and reported in err;
// the rest is still returned.
func Inventory(ctx context.Context, cs kubernetes.Interface, namespaces []string, start time.Time) (out []flow.Workload, err error) {
	if len(namespaces) == 0 {
		namespaces = []string{metav1.NamespaceAll}
	}
	var errs []error
	failed := func(kind string, err error) bool {
		if err != nil {
			errs = append(errs, fmt.Errorf("list %s: %w", kind, err))
		}
		return err != nil
	}
	add := func(kind string, m metav1.ObjectMeta, hostNetwork bool) {
		if !hostNetwork {
			out = append(out, flow.Workload{Namespace: m.Namespace, Name: m.Name, Kind: kind})
		}
	}
	for _, ns := range namespaces {
		if l, err := cs.AppsV1().Deployments(ns).List(ctx, metav1.ListOptions{}); !failed("deployments", err) {
			for _, d := range l.Items {
				if d.Spec.Replicas == nil || *d.Spec.Replicas > 0 {
					add("Deployment", d.ObjectMeta, d.Spec.Template.Spec.HostNetwork)
				}
			}
		}
		if l, err := cs.AppsV1().StatefulSets(ns).List(ctx, metav1.ListOptions{}); !failed("statefulsets", err) {
			for _, s := range l.Items {
				if s.Spec.Replicas == nil || *s.Spec.Replicas > 0 {
					add("StatefulSet", s.ObjectMeta, s.Spec.Template.Spec.HostNetwork)
				}
			}
		}
		if l, err := cs.AppsV1().DaemonSets(ns).List(ctx, metav1.ListOptions{}); !failed("daemonsets", err) {
			for _, d := range l.Items {
				if d.Status.DesiredNumberScheduled > 0 {
					add("DaemonSet", d.ObjectMeta, d.Spec.Template.Spec.HostNetwork)
				}
			}
		}
		if l, err := cs.BatchV1().CronJobs(ns).List(ctx, metav1.ListOptions{}); !failed("cronjobs", err) {
			for _, c := range l.Items {
				if (c.Spec.Suspend != nil && *c.Spec.Suspend) || c.Spec.JobTemplate.Spec.Template.Spec.HostNetwork {
					continue
				}
				out = append(out, flow.Workload{
					Namespace: c.Namespace, Name: c.Name, Kind: "CronJob",
					Schedule: c.Spec.Schedule, Ran: ranSince(c.Status, start),
				})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Key() != out[j].Key() {
			return out[i].Key() < out[j].Key()
		}
		return out[i].Kind < out[j].Kind
	})
	return out, errors.Join(errs...)
}

// ranSince reports whether a job was running at some point after start.
func ranSince(s batchv1.CronJobStatus, start time.Time) bool {
	// API times have one-second precision.
	start = start.Truncate(time.Second)
	return len(s.Active) > 0 ||
		(s.LastScheduleTime != nil && !s.LastScheduleTime.Time.Before(start)) ||
		(s.LastSuccessfulTime != nil && !s.LastSuccessfulTime.Time.Before(start))
}
