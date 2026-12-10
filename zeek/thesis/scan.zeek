##! Port scan / address scan detection with several time windows at once.
##!
##! Idea (same as Zeek's former policy/misc/scan.zeek and the bro-simple-scan
##! package): a scanner produces many FAILED TCP connection attempts
##! (SYN without answer, or SYN answered with RST) to many different
##! ports (vertical scan) or many different hosts (horizontal scan).
##!
##!   scan_port : key = (scanner, victim)  metric = unique failed dst ports
##!   scan_addr : key = (scanner, port)    metric = unique failed dst hosts
##!
##! Several windows run in parallel (default 1, 5 and 15 min) so a slow scan
##! that is invisible in a 1-minute window can still be caught in a longer one.
##! Thresholds per window are placeholders: CALIBRATE them on benign traffic
##! (analysis/evaluate.py calibrate) and justify them in the thesis.

@load ./config

module Thesis;

export {
    redef enum Notice::Type += {
        ## One host failed to connect to many ports of one victim.
        Port_Scan,
        ## One host failed to connect to many hosts on the same port.
        Address_Scan,
    };

    const scan_windows: set[interval] = { 1min, 5min, 15min } &redef;

    ## Unique failed ports on one victim (per window).  -> CALIBRATE
    const port_scan_threshold: table[interval] of double = {
        [1min]  = 15.0,
        [5min]  = 20.0,
        [15min] = 25.0,
    } &redef &default = 25.0;

    ## Unique failed hosts on one port (per window).  -> CALIBRATE
    const addr_scan_threshold: table[interval] of double = {
        [1min]  = 10.0,
        [5min]  = 15.0,
        [15min] = 20.0,
    } &redef &default = 20.0;

    ## Ports that legitimately receive many failed attempts in your lab
    ## (leave empty unless calibration shows a reason).
    const scan_ignore_ports: set[port] = {} &redef;
}

function scan_failed(c: connection)
    {
    local id = c$id;

    if ( ignored(id$orig_h) || id$resp_p in scan_ignore_ports )
        return;

    SumStats::observe("thesis.scan.port",
        [$host=id$orig_h, $str=cat(id$resp_h)], [$str=cat(id$resp_p)]);
    SumStats::observe("thesis.scan.addr",
        [$host=id$orig_h, $str=cat(id$resp_p)], [$str=cat(id$resp_h)]);
    }

# SYN seen, no answer within tcp_attempt_delay (filtered port / no host).
event connection_attempt(c: connection)
    {
    scan_failed(c);
    }

# SYN answered by RST (closed port).
event connection_rejected(c: connection)
    {
    scan_failed(c);
    }

function make_scan_sumstats(w: interval)
    {
    local rp: SumStats::Reducer = [$stream="thesis.scan.port",
                                   $apply=set(SumStats::UNIQUE)];
    local ra: SumStats::Reducer = [$stream="thesis.scan.addr",
                                   $apply=set(SumStats::UNIQUE)];
    local ws = cat(w);

    SumStats::create([$name="thesis-scan-port-" + ws,
        $epoch=w,
        $reducers=set(rp),
        $threshold=port_scan_threshold[w],
        $threshold_val = function(key: SumStats::Key, result: SumStats::Result): double
        {
        return result["thesis.scan.port"]$unique + 0.0;
        },
        $threshold_crossed = function[w](key: SumStats::Key, result: SumStats::Result)
        {
        local n = result["thesis.scan.port"]$unique;
        NOTICE([$note=Port_Scan,
                $src=key$host, $dst=to_addr(key$str), $n=n,
                $msg=fmt("%s: %d unique failed ports on %s within %s",
                         key$host, n, key$str, w),
                $sub=fmt("window=%s", w),
                $identifier=cat(key$host, key$str, w),
                $suppress_for=notice_suppress]);
        },
        $epoch_result = function[w](ts: time, key: SumStats::Key, result: SumStats::Result)
        {
        log_feature(ts, "scan_port", w, key$host, key$str,
                    "unique_failed_ports",
                    result["thesis.scan.port"]$unique + 0.0);
        }]);

    SumStats::create([$name="thesis-scan-addr-" + ws,
        $epoch=w,
        $reducers=set(ra),
        $threshold=addr_scan_threshold[w],
        $threshold_val = function(key: SumStats::Key, result: SumStats::Result): double
        {
        return result["thesis.scan.addr"]$unique + 0.0;
        },
        $threshold_crossed = function[w](key: SumStats::Key, result: SumStats::Result)
        {
        local n = result["thesis.scan.addr"]$unique;
        NOTICE([$note=Address_Scan,
                $src=key$host, $n=n,
                $msg=fmt("%s: %d unique hosts failed on port %s within %s",
                         key$host, n, key$str, w),
                $sub=fmt("window=%s port=%s", w, key$str),
                $identifier=cat(key$host, key$str, w),
                $suppress_for=notice_suppress]);
        },
        $epoch_result = function[w](ts: time, key: SumStats::Key, result: SumStats::Result)
        {
        log_feature(ts, "scan_addr", w, key$host, key$str,
                    "unique_failed_hosts",
                    result["thesis.scan.addr"]$unique + 0.0);
        }]);
    }

event zeek_init()
    {
    for ( w in scan_windows )
        make_scan_sumstats(w);
    }
