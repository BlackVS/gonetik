// Package reporting defines the optional report integration contract.
// Generating documents, PDFs and email attachments belongs to the Pro module.
package reporting

import (
	"context"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"time"
)

type Section struct {
	Title      string
	Paragraphs []string
}

type Document struct {
	Title    string
	Subtitle string
	Sections []Section
}

type Service interface {
	Build(context.Context, sqlite.ReportIntent, time.Time) (Document, error)
	Run(context.Context, domain.JobRun) (string, error)
}
