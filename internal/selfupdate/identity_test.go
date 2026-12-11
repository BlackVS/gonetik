package selfupdate

import "testing"

func TestEditionTransitionMatrix(t *testing.T) {
	for _, from := range []string{"community", "home", "pro", "full", "unknown"} {
		for _, to := range []string{"community", "home", "pro", "full", "unknown"} {
			for _, confirm := range []bool{false, true} {
				for _, target := range []string{"v1.0.0", "v1.1.0", "v1.2.0"} {
					same := from == to && from != "unknown"
					allowed := same || from == "community" && (to == "home" || to == "pro") || from == "home" && to == "pro" || from == "full" && to == "pro" || from == "pro" && to == "home" && confirm
					allowed = allowed && target != "v1.0.0" && !(same && target == "v1.1.0")
					err := CheckTransition(Identity{Product: "gonetik", Edition: from, Version: "v1.1.0"}, Identity{Product: "gonetik", Edition: to, Version: target}, confirm)
					if (err == nil) != allowed {
						t.Fatalf("%s -> %s %s confirm=%t: %v", from, to, target, confirm, err)
					}
				}
			}
		}
	}
}
