##! Threshold Random Walk (TRW) and two variants, run side by side.
##!
##!  trw       Jung, Paxson, Berger, Balakrishnan, "Fast Portscan Detection Using
##!            Sequential Hypothesis Testing", IEEE S&P 2004.
##!            Observation = outcome of a source's FIRST attempt to each distinct
##!            local ADDRESS (any port). success = SYN-ACK, failure = RST or no answer.
##!  trw_port  Same, but the "target" is (address, port), so a vertical scan of a
##!            single server is also visible (the 2004 paper does not cover
##!            vertical scans). Our adaptation -> say so in the thesis.
##!  strw      Alsaleh & van Oorschot, "Revisiting Network Scanning Detection Using
##!            Sequential Hypothesis Testing", Carleton TR-11-08, 2011.
##!            Like trw, but a failure to an (address, port) that is a KNOWN service
##!            (it answered with SYN-ACK before, or is listed in
##!            Thesis::open_services) does not count: benign hosts fail against
##!            services that are temporarily down; scanners fail against services
##!            that never existed.
##!
##! Update rule (all variants):
##!   success: L *= theta1/theta0          failure: L *= (1-theta1)/(1-theta0)
##!   L >= eta1 = PD/PF          -> scanner (notice, walk restarts)
##!   L <= eta0 = (1-PD)/(1-PF)  -> benign  (walk restarts)
##! Defaults theta0=0.8, theta1=0.2, PD=0.99, PF=0.01 (both papers): each failure
##! multiplies L by 4, so 4 failures in a row give L = 256 >= 99.
##! Run the evaluation for several eta1 values (analysis/run_grid.sh): the 2011
##! paper shows results change strongly with parameters.

@load ./config

module Thesis;

export {
    redef enum Notice::Type += {
        ## A TRW variant decided that the source is a scanner.
        TRW_Scanner,
    };

    const trw_theta0 = 0.8  &redef;  ##< P(success | benign)
    const trw_theta1 = 0.2  &redef;  ##< P(success | scanner)
    const trw_pd     = 0.99 &redef;  ##< desired detection probability (beta)
    const trw_pf     = 0.01 &redef;  ##< desired false-alarm probability (alpha)

    ## Which variants run. Remove one to switch it off.
    const trw_variants: set[string] = { "trw", "trw_port", "strw" } &redef;

    ## Forget a source after this much silence.
    const trw_state_timeout = 1hr &redef;

    ## STRW: how long a service that answered with SYN-ACK stays "known"
    ## (the 2011 paper uses 72 h to 1 week).
    const strw_service_memory = 72hrs &redef;
}

global trw_eta1: double;
global trw_eta0: double;
global trw_lr: table[string, addr] of double &default=1.0 &read_expire=trw_state_timeout;
global trw_steps: table[string, addr] of count &default=0 &read_expire=trw_state_timeout;
global trw_seen: set[string, addr, string] &read_expire=trw_state_timeout;
global strw_known: set[addr, port] &create_expire=strw_service_memory;

event zeek_init()
    {
    trw_eta1 = trw_pd / trw_pf;
    trw_eta0 = (1.0 - trw_pd) / (1.0 - trw_pf);
    }

function trw_step(v: string, c: connection, success: bool)
    {
    local src = c$id$orig_h;
    local dst = c$id$resp_h;
    local p = c$id$resp_p;

    local target = v == "trw_port" ? fmt("%s:%s", dst, p) : cat(dst);

    if ( v == "strw" && ! success &&
         ( [dst, p] in strw_known || [dst, p] in open_services ) )
        return;    # failure to a known service: not evidence of scanning

    # only the FIRST contact with a target counts
    if ( [v, src, target] in trw_seen )
        return;
    add trw_seen[v, src, target];

    local lr = trw_lr[v, src];
    if ( success )
        lr = lr * (trw_theta1 / trw_theta0);
    else
        lr = lr * ((1.0 - trw_theta1) / (1.0 - trw_theta0));

    trw_steps[v, src] += 1;
    local n = trw_steps[v, src];

    if ( lr >= trw_eta1 )
        {
        NOTICE([$note=TRW_Scanner, $src=src, $n=n,
                $msg=fmt("%s: %s is a scanner after %d first-contact outcomes (LR=%.1f >= %.1f)",
                         v, src, n, lr, trw_eta1),
                $sub=fmt("variant=%s", v),
                $identifier=cat(v, src),
                $suppress_for=notice_suppress]);
        log_feature(network_time(), v, 0secs, src, "", "steps_to_decision", n + 0.0);
        lr = 1.0;
        trw_steps[v, src] = 0;
        }
    else if ( lr <= trw_eta0 )
        {
        lr = 1.0;   # benign decision: restart the walk (continuous monitoring)
        trw_steps[v, src] = 0;
        }

    trw_lr[v, src] = lr;
    }

function trw_observe(c: connection, success: bool)
    {
    if ( ignored(c$id$orig_h) || ! is_internal(c$id$resp_h) )
        return;

    if ( success )
        add strw_known[c$id$resp_h, c$id$resp_p];

    for ( v in trw_variants )
        trw_step(v, c, success);
    }

# SYN-ACK seen from the responder -> the target exists and the port is open.
event connection_established(c: connection)
    {
    trw_observe(c, T);
    }

# SYN without any answer within tcp_attempt_delay (5 s).
event connection_attempt(c: connection)
    {
    trw_observe(c, F);
    }

# SYN answered by RST: host exists, port closed.
event connection_rejected(c: connection)
    {
    trw_observe(c, F);
    }
