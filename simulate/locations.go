package simulate

import (
	"sort"
	"strings"
)

// Location search results, as in ngx_http_core_find_static_location and ngx_http_core_find_location
const (
	rcDeclined = iota
	rcOK
	rcAgain
	rcDone
)

// locationQueue is an entry of a level's static locations while the tree is built (ngx_http_location_queue_t): an
// exact location, an inclusive one, or both with the same name, and the inclusive locations nested under it by name
type locationQueue struct {
	name      string
	exact     *location
	inclusive *location
	list      []*locationQueue
}

// treeNode is a node of the static location tree (ngx_http_location_tree_node_t). name is the part of the location
// name after the prefix the enclosing tree node already matched.
type treeNode struct {
	left         *treeNode
	right        *treeNode
	tree         *treeNode
	exact        *location
	inclusive    *location
	autoRedirect bool
	name         string
}

// buildStaticTree builds the static location tree of one level from its exact and prefix locations, in config order,
// as ngx_http_init_locations and ngx_http_init_static_location_trees do
func buildStaticTree(statics []*location) *treeNode {
	if len(statics) == 0 {
		return nil
	}

	queue := make([]*locationQueue, 0, len(statics))
	for _, loc := range statics {
		q := &locationQueue{name: loc.name}
		if loc.exact {
			q.exact = loc
		} else {
			q.inclusive = loc
		}
		queue = append(queue, q)
	}

	sort.SliceStable(queue, func(i, j int) bool {
		c := strings.Compare(queue[i].name, queue[j].name)
		if c == 0 {
			return queue[i].exact != nil && queue[j].exact == nil
		}
		return c < 0
	})

	queue = joinExactLocations(queue)
	queue = createLocationsList(queue)
	return createLocationsTree(queue, 0)
}

// joinExactLocations merges an exact and an inclusive location with the same name into one entry
// (ngx_http_join_exact_locations). nginx refuses two exact or two inclusive locations with one name, so the second is
// dropped here.
func joinExactLocations(queue []*locationQueue) []*locationQueue {
	joined := []*locationQueue{}
	for _, q := range queue {
		if n := len(joined); n > 0 && joined[n-1].name == q.name {
			last := joined[n-1]
			if last.inclusive == nil && q.inclusive != nil {
				last.inclusive = q.inclusive
			}
			continue
		}
		joined = append(joined, q)
	}
	return joined
}

// createLocationsList moves every location whose name starts with an inclusive location's name into that location's
// list, recursively (ngx_http_create_locations_list)
func createLocationsList(queue []*locationQueue) []*locationQueue {
	out := []*locationQueue{}
	for i := 0; i < len(queue); {
		q := queue[i]
		out = append(out, q)
		if q.inclusive == nil {
			i++
			continue
		}
		j := i + 1
		for j < len(queue) && len(q.name) <= len(queue[j].name) && strings.HasPrefix(queue[j].name, q.name) {
			j++
		}
		if j > i+1 {
			q.list = createLocationsList(append([]*locationQueue{}, queue[i+1:j]...))
		}
		i = j
	}
	return out
}

// createLocationsTree builds a balanced tree from a sorted list, with each entry's nested list as its inclusive
// subtree (ngx_http_create_locations_tree). ngx_queue_middle picks the element at index len/2.
func createLocationsTree(queue []*locationQueue, prefix int) *treeNode {
	middle := len(queue) / 2
	q := queue[middle]
	node := &treeNode{
		exact:        q.exact,
		inclusive:    q.inclusive,
		autoRedirect: (q.exact != nil && q.exact.autoRedirect) || (q.inclusive != nil && q.inclusive.autoRedirect),
		name:         q.name[prefix:],
	}

	left := queue[:middle]
	right := queue[middle+1:]
	if len(left) > 0 {
		node.left = createLocationsTree(left, prefix)
		if len(right) > 0 {
			node.right = createLocationsTree(right, prefix)
		}
	}
	if len(q.list) > 0 {
		node.tree = createLocationsTree(q.list, prefix+len(node.name))
	}
	return node
}

// findStaticLocation searches a static location tree for a uri as ngx_http_core_find_static_location does. It
// returns rcOK for an exact match, rcAgain for an inclusive match, rcDone for an automatic redirect to the uri with a
// trailing slash, and rcDeclined for no match, with the location that matched.
func findStaticLocation(node *treeNode, uri string) (int, *location) {
	rv := rcDeclined
	var matched *location

	for {
		if node == nil {
			return rv, matched
		}

		n := len(node.name)
		if len(uri) < n {
			n = len(uri)
		}
		rc := strings.Compare(uri[:n], node.name[:n])
		if rc != 0 {
			if rc < 0 {
				node = node.left
			} else {
				node = node.right
			}
			continue
		}

		if len(uri) > len(node.name) {
			if node.inclusive != nil {
				matched = node.inclusive
				rv = rcAgain
				uri = uri[n:]
				node = node.tree
				continue
			}
			node = node.right
			continue
		}

		if len(uri) == len(node.name) {
			if node.exact != nil {
				return rcOK, node.exact
			}
			return rcAgain, node.inclusive
		}

		if len(uri)+1 == len(node.name) && node.autoRedirect {
			if node.exact != nil {
				matched = node.exact
			} else {
				matched = node.inclusive
			}
			rv = rcDone
		}
		node = node.left
	}
}
