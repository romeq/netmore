package notify

import "github.com/romeq/netmore/internal/event"

// CompactMessageOf is MessageOf reduced to a few lines for a lock screen.
func CompactMessageOf(e *event.Event) Message {
	m := MessageOf(e)
	m.Details = ""
	m.Body = shortBody(e)
	return m
}

// headline returns the title and message for services that refuse an empty
// message: a notification with no body is sent as its title alone.
func headline(m Message) (title, body string) {
	if m.Body == "" && m.Details == "" {
		return "", m.Title
	}
	return m.Title, m.Body
}
