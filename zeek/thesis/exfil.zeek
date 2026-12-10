##! Data exfiltration (large outbound transfer) detection.
##!
##! Two complementary checks:
##!  1. Exfil_Large_Upload  (real time, per connection)
##!     ConnThreshold fires the moment one internal->external connection has
##!     sent exfil_conn_bytes. Catches "fast and loud" uploads immediately.
##!  2. Exfil_Volume  (windowed, per (src,dst) and per src)
##!     Sum of bytes sent by an internal host to external hosts within a
##!     window, AND the host must be mostly a PRODUCER in that window:
##!         PCR = (out - in) / (out + in)    in [-1, 1]
##!     (Producer-Consumer Ratio, Bullard & Gerth, FloCon 2014).
##!     Catches uploads split into many small connections. Normal web use
##!     has PCR < 0 (you download more than you upload).
##!
##! "external" = not in Thesis::internal_nets (or Site::local_nets).
##! In the lab give Kali an extra "internet" address (e.g. 198.51.100.66),
##! see the guide.

@load base/protocols/conn
@load ./config

module Thesis;

export {
    redef enum Notice::Type += {
        Exfil_Large_Upload,
        Exfil_Volume,
    };

    ## Bytes sent in ONE connection before Exfil_Large_Upload.  -> CALIBRATE
    const exfil_conn_bytes: count = 20000000 &redef;   # 20 MB

    const exfil_windows: set[interval] = { 5min, 30min, 1hr } &redef;

    ## Bytes sent to external hosts within the window.  -> CALIBRATE
    const exfil_window_bytes: table[interval] of double = {
        [5min]  = 20000000.0,
        [30min] = 50000000.0,
        [1hr]   = 100000000.0,
    } &redef &default = 100000000.0;

    ## Minimum PCR for Exfil_Volume.  -> CALIBRATE
    const exfil_min_pcr = 0.5 &redef;

    ## External destinations that are allowed to receive large uploads
    ## (e.g. a known backup service).
    const exfil_allowed_dst: set[subnet] = {} &redef;
}

function exfil_candidate(id: conn_id): bool
    {
    return is_internal(id$orig_h) && ! is_internal(id$resp_h)
           && id$resp_h !in exfil_allowed_dst && ! ignored(id$orig_h);
    }

event new_connection(c: connection)
    {
    if ( exfil_candidate(c$id) )
        ConnThreshold::set_bytes_threshold(c, exfil_conn_bytes, T);
    }

event ConnThreshold::bytes_threshold_crossed(c: connection, threshold: count, is_orig: bool)
    {
    if ( ! is_orig || ! exfil_candidate(c$id) )
        return;

    NOTICE([$note=Exfil_Large_Upload, $conn=c, $n=threshold,
            $msg=fmt("%s has sent more than %d bytes to external host %s in one connection (%s)",
                     c$id$orig_h, threshold, c$id$resp_h, c$id$resp_p),
            $identifier=cat(c$id$orig_h, c$id$resp_h),
            $suppress_for=notice_suppress]);
    }

event connection_state_remove(c: connection)
    {
    if ( ! exfil_candidate(c$id) )
        return;

    local out = c$orig$size;
    local inn = c$resp$size;

    SumStats::observe("thesis.exfil.out", [$host=c$id$orig_h, $str=cat(c$id$resp_h)], [$num=out]);
    SumStats::observe("thesis.exfil.in",  [$host=c$id$orig_h, $str=cat(c$id$resp_h)], [$num=inn]);
    SumStats::observe("thesis.exfil.out.all", [$host=c$id$orig_h], [$num=out]);
    SumStats::observe("thesis.exfil.in.all",  [$host=c$id$orig_h], [$num=inn]);
    }

function pcr(out: double, inn: double): double
    {
    if ( out + inn == 0.0 )
        return 0.0;
    return (out - inn) / (out + inn);
    }

function make_exfil_sumstats(w: interval, all_dst: bool)
    {
    local s_out = all_dst ? "thesis.exfil.out.all" : "thesis.exfil.out";
    local s_in  = all_dst ? "thesis.exfil.in.all"  : "thesis.exfil.in";
    local det   = all_dst ? "exfil_src" : "exfil";
    local ro: SumStats::Reducer = [$stream=s_out, $apply=set(SumStats::SUM)];
    local ri: SumStats::Reducer = [$stream=s_in,  $apply=set(SumStats::SUM)];

    SumStats::create([$name=fmt("thesis-%s-%s", det, w),
        $epoch=w,
        $reducers=set(ro, ri),
        $threshold=exfil_window_bytes[w],
        $threshold_val = function[s_out, s_in](key: SumStats::Key, result: SumStats::Result): double
        {
        local o = s_out in result ? result[s_out]$sum : 0.0;
        local i = s_in in result ? result[s_in]$sum : 0.0;
        return pcr(o, i) >= exfil_min_pcr ? o : 0.0;
        },
        $threshold_crossed = function[w, s_out, s_in, det](key: SumStats::Key, result: SumStats::Result)
        {
        local o = s_out in result ? result[s_out]$sum : 0.0;
        local i = s_in in result ? result[s_in]$sum : 0.0;
        local kstr = key?$str ? key$str : "";
        local dst_txt = kstr == "" ? "external hosts" : kstr;
        NOTICE([$note=Exfil_Volume, $src=key$host,
                $msg=fmt("%s sent %.1f MB to %s within %s (received %.1f MB, PCR=%.2f)",
                         key$host, o / 1e6, dst_txt, w, i / 1e6, pcr(o, i)),
                $sub=fmt("window=%s detector=%s", w, det),
                $identifier=cat(key$host, kstr, w),
                $suppress_for=notice_suppress]);
        },
        $epoch_result = function[w, s_out, s_in, det](ts: time, key: SumStats::Key, result: SumStats::Result)
        {
        local o = s_out in result ? result[s_out]$sum : 0.0;
        local i = s_in in result ? result[s_in]$sum : 0.0;
        local kstr = key?$str ? key$str : "";
        log_feature(ts, det, w, key$host, kstr, "bytes_out", o);
        log_feature(ts, det, w, key$host, kstr, "bytes_in", i);
        # PCR is in [-1,1]; logged shifted by +2 so it passes feature_min_value
        log_feature(ts, det, w, key$host, kstr, "pcr_plus2", pcr(o, i) + 2.0);
        }]);
    }

event zeek_init()
    {
    for ( w in exfil_windows )
        {
        make_exfil_sumstats(w, F);
        make_exfil_sumstats(w, T);
        }
    }
