//go:build !race

package rules_test

// raceEnabled is whether the tests run under the race detector, which slows them down too much for timing checks on
// large configs
const raceEnabled = false
