package notify

import (
	"context"
	"testing"

	"github.com/romeq/netmore/internal/event"
)

func TestEmptyBodyUsesTitleAsMessage(t *testing.T) {
	const title = "[MEDIUM] SSH login: alice from 203.0.113.7 (publickey)"
	m := Message{Title: title, Severity: event.Medium}
	send := func(t *testing.T, c TargetConfig) (*capture, string) {
		t.Helper()
		var cp capture
		c.URL = cp.server(t).URL
		r, err := Build(c, event.Info, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Notifier.Send(context.Background(), m); err != nil {
			t.Fatal(err)
		}
		return &cp, cp.body[0]
	}

	cp, body := send(t, TargetConfig{Type: "ntfy", Topic: "alerts"})
	if body != title || cp.reqs[0].Header.Get("Title") != "" {
		t.Errorf("ntfy body %q, Title header %q", body, cp.reqs[0].Header.Get("Title"))
	}
	_, body = send(t, TargetConfig{Type: "pushover", Token: "tok", UserKey: "usr"})
	if f := formBody(t, body); f.Get("message") != title || f.Has("title") {
		t.Errorf("pushover form %v", f)
	}
	_, body = send(t, TargetConfig{Type: "gotify", Token: "tok"})
	if j := jsonBody(t, body); j["message"] != title || j["title"] != nil {
		t.Errorf("gotify payload %v", j)
	}
	if _, ok := jsonBody(t, body)["title"]; ok {
		t.Error("gotify payload has a title key")
	}
	_, body = send(t, TargetConfig{Type: "apprise", Key: "k"})
	j := jsonBody(t, body)
	if _, ok := j["title"]; ok || j["body"] != title {
		t.Errorf("apprise payload %v", j)
	}
}
