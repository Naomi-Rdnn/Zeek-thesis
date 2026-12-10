##! SSH password guessing (brute force) detection.
##!
##! SSH is encrypted, so Zeek cannot read the password. Zeek's SSH analyzer
##! INFERS authentication results from packet sizes. This is a heuristic ->
##! validate it in the thesis: compare Zeek's count with the real count in
##! /var/log/auth.log on the server (journalctl -u ssh). See the comment
##! above connection_state_remove below for a known failure of the heuristic.
##!
##! Metrics (several windows in parallel, default 1, 5, 30 min):
##!   ssh_fail      key=(src, dst)  failed attempts from one client to one server
##!   ssh_fail_dst  key=dst         failed attempts against one server from ALL
##!                                 clients, plus number of distinct clients
##!                                 (distributed brute force, Javed & Paxson 2013)
##! Extra notice: a client that was flagged as a guesser later logs in
##! successfully -> likely compromised account.
##!
##! Zeek's own policy/protocols/ssh/detect-bruteforcing.zeek (30 failed
##! connections in 30 min) is the BASELINE to compare against.

@load base/protocols/ssh
@load ./config

module Thesis;

export {
    redef enum Notice::Type += {
        SSH_Bruteforce,
        SSH_Bruteforce_Success,
        SSH_Distributed_Bruteforce,
    };

    const ssh_windows: set[interval] = { 1min, 5min, 30min } &redef;

    ## Failed attempts from one client to one server.  -> CALIBRATE
    const ssh_fail_threshold: table[interval] of double = {
        [1min]  = 10.0,
        [5min]  = 15.0,
        [30min] = 20.0,
    } &redef &default = 20.0;

    ## Failed attempts against one server, all clients together.  -> CALIBRATE
    const ssh_dst_fail_threshold: table[interval] of double = {
        [1min]  = 20.0,
        [5min]  = 30.0,
        [30min] = 40.0,
    } &redef &default = 40.0;

    ## ... and the attempts must come from at least this many clients.
    const ssh_dst_min_sources = 2 &redef;

    ## How long a flagged (src, dst) pair is remembered for the
    ## "successful login after guessing" notice.
    const ssh_guesser_memory = 1hr &redef;
}

global ssh_guessers: set[addr, addr] &create_expire=ssh_guesser_memory;

# Count failures when the SSH connection ends.
#
# Why not only ssh_auth_attempted? Zeek infers each attempt from the SIZE of
# encrypted server packets. Tested with Zeek 8.0.4 + OpenSSH 9.6: the server
# sends EXT_INFO together with the first USERAUTH_FAILURE, so the reference
# size is wrong and later failures are NOT recognised (auth_success stays
# unset, auth_attempts = 0). Zeek's own detect-bruteforcing.zeek then sees
# nothing. Rule used here instead (document it in the thesis):
#   key exchange finished (cipher known) AND login not successful
#   => failed connection, counted as max(1, attempts Zeek did see).
# Successful logins ARE recognised reliably (packet of fixed size).
event connection_state_remove(c: connection)
    {
    if ( ! c?$ssh || ignored(c$id$orig_h) )
        return;

    local s = c$ssh;
    if ( ! s?$client || ! s?$server || ! s?$cipher_alg )
        return;    # no complete key exchange (banner grab, port scan)

    local failed = 0;
    if ( s?$auth_success && s$auth_success )
        failed = s$auth_attempts > 1 ? s$auth_attempts - 1 : 0;
    else
        failed = s$auth_attempts > 1 ? s$auth_attempts : 1;

    if ( failed == 0 )
        return;

    SumStats::observe("thesis.ssh.fail",
        [$host=c$id$orig_h, $str=cat(c$id$resp_h)], [$num=failed]);
    SumStats::observe("thesis.ssh.fail.dst",
        [$host=c$id$resp_h], [$num=failed]);
    SumStats::observe("thesis.ssh.fail.dst.src",
        [$host=c$id$resp_h], [$str=cat(c$id$orig_h)]);
    }

event ssh_auth_successful(c: connection, auth_method_none: bool)
    {
    if ( [c$id$orig_h, c$id$resp_h] in ssh_guessers )
        NOTICE([$note=SSH_Bruteforce_Success, $conn=c,
                $msg=fmt("%s logged in to %s after being flagged as password guesser",
                         c$id$orig_h, c$id$resp_h),
                $identifier=cat(c$id$orig_h, c$id$resp_h),
                $suppress_for=notice_suppress]);
    }

function make_ssh_sumstats(w: interval)
    {
    local r1: SumStats::Reducer = [$stream="thesis.ssh.fail",
                                   $apply=set(SumStats::SUM)];
    local r2: SumStats::Reducer = [$stream="thesis.ssh.fail.dst",
                                   $apply=set(SumStats::SUM)];
    local r3: SumStats::Reducer = [$stream="thesis.ssh.fail.dst.src",
                                   $apply=set(SumStats::UNIQUE)];
    local ws = cat(w);

    SumStats::create([$name="thesis-ssh-fail-" + ws,
        $epoch=w,
        $reducers=set(r1),
        $threshold=ssh_fail_threshold[w],
        $threshold_val = function(key: SumStats::Key, result: SumStats::Result): double
        {
        return result["thesis.ssh.fail"]$sum;
        },
        $threshold_crossed = function[w](key: SumStats::Key, result: SumStats::Result)
        {
        local dst = to_addr(key$str);
        add ssh_guessers[key$host, dst];
        NOTICE([$note=SSH_Bruteforce, $src=key$host, $dst=dst,
                $n=double_to_count(result["thesis.ssh.fail"]$sum),
                $msg=fmt("%s: %.0f failed SSH logins to %s within %s",
                         key$host, result["thesis.ssh.fail"]$sum, dst, w),
                $sub=fmt("window=%s", w),
                $identifier=cat(key$host, key$str, w),
                $suppress_for=notice_suppress]);
        },
        $epoch_result = function[w](ts: time, key: SumStats::Key, result: SumStats::Result)
        {
        log_feature(ts, "ssh_fail", w, key$host, key$str, "failed_attempts",
                    result["thesis.ssh.fail"]$sum);
        }]);

    SumStats::create([$name="thesis-ssh-dst-" + ws,
        $epoch=w,
        $reducers=set(r2, r3),
        $threshold=ssh_dst_fail_threshold[w],
        $threshold_val = function(key: SumStats::Key, result: SumStats::Result): double
        {
        local n = result["thesis.ssh.fail.dst.src"]$unique;
        return n >= ssh_dst_min_sources ? result["thesis.ssh.fail.dst"]$sum : 0.0;
        },
        $threshold_crossed = function[w](key: SumStats::Key, result: SumStats::Result)
        {
        local f = result["thesis.ssh.fail.dst"]$sum;
        local n = result["thesis.ssh.fail.dst.src"]$unique;
        NOTICE([$note=SSH_Distributed_Bruteforce, $dst=key$host, $n=n,
                $msg=fmt("server %s: %.0f failed SSH logins from %d clients within %s",
                         key$host, f, n, w),
                $sub=fmt("window=%s", w),
                $identifier=cat(key$host, w),
                $suppress_for=notice_suppress]);
        },
        $epoch_result = function[w](ts: time, key: SumStats::Key, result: SumStats::Result)
        {
        log_feature(ts, "ssh_fail_dst", w, key$host, "", "failed_attempts",
                    result["thesis.ssh.fail.dst"]$sum);
        log_feature(ts, "ssh_fail_dst", w, key$host, "", "unique_sources",
                    result["thesis.ssh.fail.dst.src"]$unique + 0.0);
        }]);
    }

event zeek_init()
    {
    for ( w in ssh_windows )
        make_ssh_sumstats(w);
    }
