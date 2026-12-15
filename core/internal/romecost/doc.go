// Package romecost measures what the matrix's cost cells measure, in one host and without the lab: the server's
// CPU per GB of a bulk transfer and the peak resident memory (VmHWM) of the server's and the client's processes,
// for Cuven Rome and for Hysteria 2.
//
// Every side runs in its own process, so /proc gives each one's CPU and peak memory as the matrix reads them:
//
//   - Rome: the relay (core/internal/rometest's relay, with the product's resume settings: 30 s grace, 8 MiB per
//     flow) and the client (core/romeclient's Session, flows opened with OpenTCP, no netstack) are this test binary
//     started again in a role (ROMECOST_ROLE);
//   - Hysteria 2: the hysteria binary (HYSTERIA_BIN, built by scripts/lab/build-rivals.sh) as server and as client,
//     the client's SOCKS5 port driven by this process;
//   - the origin runs in this process and is measured by nobody.
//
// Paths run over loopback; ROMECOST_DELAY (e.g. 40ms) puts a UDP proxy that delays every packet by that much each
// way between client and server (carrier Q and Hysteria 2's QUIC; this process runs it, unmeasured). It is test only
// and runs only when asked:
//
//	cd core && CUVEN_ROMECOST=1 HYSTERIA_BIN=/path/to/hysteria go test -count=1 -v -run TestCost ./internal/romecost
//
// ROMECOST_RUNS (1) repeats each cell in fresh processes and gives the mean and range; ROMECOST_SCALE multiplies
// every transfer's size; ROMECOST_RELAY_CC sets the relay's QUIC sender (-rome-quic-cc);
// ROMECOST_EXP is the Rome experiment set of relay and client (core/rome/exp); ROMECOST_RESUME_SESSION_KB sets the
// relay's -rome-resume-session-kb. ROMECOST_SYSTEMS (rome,hy2),
// ROMECOST_CELLS (dl20,dlmax,ul20,ulmax,idle,flows10) and ROMECOST_PROFILE=dir (the Rome relay's and client's CPU
// and heap profiles, and, for a paced cell, the hysteria server's over the transfer when HYSTERIA_BIN was built with
// -tags pprof, or over the first ROMECOST_HY2_PROFILE_SECONDS of any cell; HYSTERIA_CLIENT_BIN then names a build without it for the client, as only one process can serve
// pprof's :6060) choose what runs. ROMECOST_UP_WRITE caps an upload's writes: 1240 writes one TCP segment at a
// time, as the product client's netstack hands the uplink to its flow, one HTTP/3 DATA frame each.
package romecost
