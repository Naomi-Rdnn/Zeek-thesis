##! UPSD-style slow port scan detection, after
##! Ring, Landes, Hotho, "Detection of slow port scans in flow-based network
##! traffic", PLOS ONE 13(9) e0204507, 2018.
##!
##! Idea: instead of counting failures inside ONE time window (which a slow
##! scanner can stay under), build one "network event" per source host per
##! window (delta = 60 s) and feed the events into a sequential hypothesis test
##! that carries its evidence ACROSS windows. A scanner that sends one probe
##! every 5 minutes still produces a failing event in every window it is active.
##!
##! Indicators per (source, window) -- uses network knowledge
##! (Thesis::live_hosts, Thesis::open_services from analysis/make_netinfo.py):
##!   NeIP   requests to internal IPs that do not exist. In a single Ethernet
##!          subnet a probe to a dead IP never leaves the scanner as TCP, only
##!          as an ARP request, so ARP requests count as well (our adaptation).
##!   NeTCP  TCP requests to a live internal host on a port it does not offer.
##!   ICMP   ICMP unreachable messages sent back to the source (UDP scans).
##!   RST, RwA (request without answer) are logged as features only: the paper
##!          leaves them out of the decision because normal traffic triggers them.
##! Event "success" <=> NeIP + NeTCP + ICMP == 0.
##! Sequential test as in TRW: success L *= theta1/theta0, failure
##! L *= (1-theta1)/(1-theta0); scanner if L >= eta1, benign if L <= eta0,
##! then L restarts at 1. The paper's two settings:
##!   maxDect: eta1 = 99,  eta0 = 0.01      minFP: eta1 = 999, eta0 = 0.001
##! (theta1 = 0.2, theta0 = 0.8 in both). The paper prints its exact update
##! equation as an image. Default here (upsd_alpha_weighted=T): a failing
##! window multiplies L by (1-theta1)/(1-theta0) * alpha_i, so a fast scan with
##! many indicators is decided in one window and a slow one accumulates.
##! upsd_alpha_weighted=F gives the plain binary update. CHECK the paper's
##! equation and state which one you use.

@load ./config

module Thesis;

export {
    redef enum Notice::Type += {
        UPSD_Scanner,
    };

    const upsd_window = 60sec &redef;     ##< delta in the paper
    const upsd_theta0 = 0.8 &redef;
    const upsd_theta1 = 0.2 &redef;
    const upsd_eta1 = 99.0 &redef;        ##< maxDect; use 999.0 for minFP
    const upsd_eta0 = 0.01 &redef;        ##< maxDect; use 0.001 for minFP
    const upsd_state_timeout = 24hrs &redef;
    ## Count ARP requests for non-existent internal IPs as NeIP.
    const upsd_use_arp = T &redef;
    ## Failure update multiplied by alpha_i (number of indicators in the window).
    ## Our reading of the paper ("alpha_i set to 1 to avoid multiplying by zero"
    ## only makes sense if alpha_i is a factor). F = plain binary SPRT update.
    ## CHECK the equation in the paper's PDF and say which one you use.
    const upsd_alpha_weighted = T &redef;
    ## Hosts seen sending traffic are treated as existing, even if they are
    ## missing from live_hosts (e.g. the attacker itself, new laptops).
    const upsd_learn_live = T &redef;
}

global upsd_lr: table[addr] of double &default=1.0 &read_expire=upsd_state_timeout;
global upsd_n: table[addr] of count &default=0 &read_expire=upsd_state_timeout;
global upsd_succession: table[addr] of count &default=0 &read_expire=upsd_state_timeout;
global upsd_seen: set[addr] &create_expire=upsd_state_timeout;

function upsd_exists(a: addr): bool
    {
    return a in live_hosts || ( upsd_learn_live && a in upsd_seen );
    }

function is_broadcast_addr(a: addr): bool
    {
    return a == 255.255.255.255 || /\.255$/ in cat(a);
    }

function is_multicast_addr(a: addr): bool
    {
    return a in 224.0.0.0/4 || a in [ff00::]/8;
    }

function upsd_skip_dst(a: addr): bool
    {
    return ! is_internal(a) || is_multicast_addr(a) || is_broadcast_addr(a);
    }


event new_connection(c: connection)
    {
    local src = c$id$orig_h;
    local dst = c$id$resp_h;
    if ( is_internal(src) )
        add upsd_seen[src];
    if ( ignored(src) || upsd_skip_dst(dst) )
        return;
    # ICMP flows are answers (unreachable, echo reply...), not requests
    if ( get_port_transport_proto(c$id$resp_p) == icmp )
        return;

    SumStats::observe("thesis.upsd.act", [$host=src], [$num=1]);

    if ( |live_hosts| > 0 && ! upsd_exists(dst) )
        SumStats::observe("thesis.upsd.neip", [$host=src], [$str=cat(dst)]);
    else if ( get_port_transport_proto(c$id$resp_p) == tcp && |open_services| > 0
              && [dst, c$id$resp_p] !in open_services )
        SumStats::observe("thesis.upsd.netcp", [$host=src],
                          [$str=fmt("%s:%s", dst, c$id$resp_p)]);
    }

event arp_request(mac_src: string, mac_dst: string, SPA: addr, SHA: string,
                  TPA: addr, THA: string)
    {
    if ( is_internal(SPA) )
        add upsd_seen[SPA];
    if ( ! upsd_use_arp || ignored(SPA) || SPA == TPA || upsd_skip_dst(TPA) )
        return;
    if ( |live_hosts| == 0 || upsd_exists(TPA) )
        return;

    SumStats::observe("thesis.upsd.act", [$host=SPA], [$num=1]);
    SumStats::observe("thesis.upsd.neip", [$host=SPA], [$str=cat(TPA)]);
    }

event arp_reply(mac_src: string, mac_dst: string, SPA: addr, SHA: string,
                TPA: addr, THA: string)
    {
    if ( is_internal(SPA) )
        add upsd_seen[SPA];
    }

event icmp_unreachable(c: connection, info: icmp_info, code: count, context: icmp_context)
    {
    # c is the ICMP flow (target -> prober); context holds the original probe
    local prober = context$id$orig_h;
    if ( ignored(prober) )
        return;
    SumStats::observe("thesis.upsd.act", [$host=prober], [$num=1]);
    SumStats::observe("thesis.upsd.icmp", [$host=prober], [$num=1]);
    }

event connection_rejected(c: connection)
    {
    if ( ! ignored(c$id$orig_h) && ! upsd_skip_dst(c$id$resp_h) )
        SumStats::observe("thesis.upsd.rst", [$host=c$id$orig_h],
                          [$str=fmt("%s:%s", c$id$resp_h, c$id$resp_p)]);
    }

event connection_attempt(c: connection)
    {
    if ( ! ignored(c$id$orig_h) && ! upsd_skip_dst(c$id$resp_h) )
        SumStats::observe("thesis.upsd.rwa", [$host=c$id$orig_h],
                          [$str=fmt("%s:%s", c$id$resp_h, c$id$resp_p)]);
    }

function upsd_val(result: SumStats::Result, s: string, unique: bool): double
    {
    if ( s !in result )
        return 0.0;
    return unique ? result[s]$unique + 0.0 : result[s]$sum;
    }

event zeek_init()
    {
    local reducers: set[SumStats::Reducer] = {
        [$stream="thesis.upsd.act",   $apply=set(SumStats::SUM)],
        [$stream="thesis.upsd.neip",  $apply=set(SumStats::UNIQUE)],
        [$stream="thesis.upsd.netcp", $apply=set(SumStats::UNIQUE)],
        [$stream="thesis.upsd.icmp",  $apply=set(SumStats::SUM)],
        [$stream="thesis.upsd.rst",   $apply=set(SumStats::UNIQUE)],
        [$stream="thesis.upsd.rwa",   $apply=set(SumStats::UNIQUE)],
    };

    SumStats::create([$name="thesis-upsd",
        $epoch=upsd_window,
        $reducers=reducers,
        $epoch_result = function(ts: time, key: SumStats::Key, result: SumStats::Result)
        {
        local src = key$host;
        local neip  = upsd_val(result, "thesis.upsd.neip", T);
        local netcp = upsd_val(result, "thesis.upsd.netcp", T);
        local icmpn = upsd_val(result, "thesis.upsd.icmp", F);
        local alpha = neip + netcp + icmpn;
        local w = upsd_window;

        # succession count (filters short misconfigurations in the paper)
        if ( alpha == 0.0 )
            upsd_succession[src] = 0;
        else
            upsd_succession[src] += 1;

        local lr = upsd_lr[src];
        if ( alpha == 0.0 )
            lr = lr * (upsd_theta1 / upsd_theta0);
        else
            lr = lr * ((1.0 - upsd_theta1) / (1.0 - upsd_theta0))
                    * ( upsd_alpha_weighted ? alpha : 1.0 );
        upsd_n[src] += 1;

        log_feature(ts, "upsd", w, src, "", "neip", neip);
        log_feature(ts, "upsd", w, src, "", "netcp", netcp);
        log_feature(ts, "upsd", w, src, "", "icmp_err", icmpn);
        log_feature(ts, "upsd", w, src, "", "rst", upsd_val(result, "thesis.upsd.rst", T));
        log_feature(ts, "upsd", w, src, "", "rwa", upsd_val(result, "thesis.upsd.rwa", T));
        log_feature(ts, "upsd", w, src, "", "alpha", alpha);
        log_feature(ts, "upsd", w, src, "", "succession", upsd_succession[src] + 0.0);
        # log10(L) shifted by +10 so that values < 1 pass feature_min_value
        log_feature(ts, "upsd", w, src, "", "log10_lr_plus10", log10(lr) + 10.0);

        if ( lr >= upsd_eta1 )
            {
            NOTICE([$note=UPSD_Scanner, $src=src, $n=upsd_n[src],
                    $msg=fmt("upsd: %s is a scanner after %d network events (LR=%.1f >= %.1f; last window NeIP=%.0f NeTCP=%.0f ICMP=%.0f)",
                             src, upsd_n[src], lr, upsd_eta1, neip, netcp, icmpn),
                    $sub=fmt("variant=upsd eta1=%.0f", upsd_eta1),
                    $identifier=cat("upsd", src),
                    $suppress_for=notice_suppress]);
            lr = 1.0;
            upsd_n[src] = 0;
            }
        else if ( lr <= upsd_eta0 )
            {
            lr = 1.0;
            upsd_n[src] = 0;
            }
        upsd_lr[src] = lr;
        }]);
    }
