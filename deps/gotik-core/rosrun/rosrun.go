// Package rosrun defines the execution seam between RouterOS transport
// implementations and their consumers. rosclient.Client satisfies Runner;
// higher layers (gotik-mcp's mode router, gonetik's drivers) add write
// routing and transactions on top.
package rosrun

import "context"

// Runner executes one RouterOS CLI command and returns its output.
type Runner interface {
	Run(ctx context.Context, command string) (string, error)
}

// WriteRunner is implemented by runners that route write commands through a
// different path than reads (e.g. safe-mode transactions).
type WriteRunner interface {
	RunWrite(ctx context.Context, command string) (string, error)
}

// TxnRunner is implemented by runners that support explicit multi-write
// transactions (RouterOS safe mode: all-or-nothing).
type TxnRunner interface {
	BeginTxn(ctx context.Context) error
	CommitTxn(ctx context.Context) error
	RollbackTxn(ctx context.Context) error
}
