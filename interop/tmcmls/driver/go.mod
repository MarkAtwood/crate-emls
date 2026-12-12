// The tmc/mls interop driver. It is built in workspace mode (go.work),
// against the tmc/mls checkout that scripts/fetch-test-vectors.sh pins in
// testdata/tmc-mls, so that tmc/mls's own go.sum vouches for its
// dependencies; the driver has none of its own.
module emls.invalid/interop/tmcmls/driver

go 1.27
