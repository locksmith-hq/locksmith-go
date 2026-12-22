package locksmith

import (
	"context"
	"errors"
	"iter"
)

// PageFunc fetches one page of a list. cursor is nil for the first page and the previous page's
// `next` after that; it returns the page's items and its `next` (nil or empty on the last page).
//
// With the generated management client a PageFunc is usually a few lines:
//
//	limit := int32(50)
//	agents := func(ctx context.Context, cursor *string) ([]management.Agent, *string, error) {
//		r, err := mc.ListAgentsWithResponse(ctx, &management.ListAgentsParams{Limit: &limit, Cursor: cursor})
//		if err != nil {
//			return nil, nil, err
//		}
//		return r.JSON200.Items, r.JSON200.Next, nil
//	}
type PageFunc[T any] func(ctx context.Context, cursor *string) (items []T, next *string, err error)

// ErrCursorLoop is returned when a list hands back a cursor it already gave, which would
// otherwise page forever.
var ErrCursorLoop = errors.New("locksmith: the list returned a cursor it already gave")

// All iterates over every item of a paged `{items, next}` list, fetching pages as needed. It stops
// at the first error, which it yields with a zero item.
//
//	for agent, err := range locksmith.All(ctx, agents) {
//		if err != nil { return err }
//		fmt.Println(agent.Id)
//	}
func All[T any](ctx context.Context, fetch PageFunc[T]) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		var cursor *string
		seen := map[string]bool{}
		for {
			if err := ctx.Err(); err != nil {
				var zero T
				yield(zero, err)
				return
			}
			items, next, err := fetch(ctx, cursor)
			if err != nil {
				var zero T
				yield(zero, err)
				return
			}
			for _, it := range items {
				if !yield(it, nil) {
					return
				}
			}
			if next == nil || *next == "" {
				return
			}
			if seen[*next] {
				var zero T
				yield(zero, ErrCursorLoop)
				return
			}
			n := *next
			seen[n] = true
			cursor = &n
		}
	}
}

// Collect reads every page of a list into one slice.
func Collect[T any](ctx context.Context, fetch PageFunc[T]) ([]T, error) {
	var out []T
	for it, err := range All(ctx, fetch) {
		if err != nil {
			return out, err
		}
		out = append(out, it)
	}
	return out, nil
}
