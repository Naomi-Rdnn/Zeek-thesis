##! DNS tunneling / DNS exfiltration detection.
##!
##! A DNS tunnel carries data inside the query names:
##!     <encoded-data>.<encoded-data>.t.attacker-domain.mn
##! so, for ONE client and ONE base domain, it produces
##!   * many UNIQUE subdomains (caching would make repeated names useless),
##!   * long labels, high character entropy,
##!   * often unusual record types (TXT, NULL, CNAME, MX) to get data back.
##! The amount of unique information sent to one domain is the core idea of
##! Paxson et al., "Practical Comprehensive Bounds on Surreptitious
##! Communication over DNS", USENIX Security 2013.
##!
##! Key = (client, base domain), several windows in parallel (1, 5, 30 min).
##! Detection metric : number of unique subdomains     -> CALIBRATE
##! Logged as features: unique subdomains, approx. unique bytes, max label
##! length, mean entropy, number of TXT/NULL queries, number of queries.

@load base/protocols/dns
@load ./config

module Thesis;

export {
    redef enum Notice::Type += {
        DNS_Tunnel,
        DNS_Long_Label,
    };

    const dns_windows: set[interval] = { 1min, 5min, 30min } &redef;

    ## Unique subdomains under one base domain from one client.  -> CALIBRATE
    const dns_unique_threshold: table[interval] of double = {
        [1min]  = 30.0,
        [5min]  = 60.0,
        [30min] = 150.0,
    } &redef &default = 150.0;

    ## A single label at least this long raises DNS_Long_Label. Max is 63.
    ## -> CALIBRATE (set to 64 to disable)
    const dns_long_label_len = 50 &redef;

    ## Number of labels of the "base domain". Multi-part public suffixes
    ## below use one label more (example: example.com.mn).
    const dns_multi_part_suffixes: set[string] = {
        "com.mn", "gov.mn", "edu.mn", "org.mn", "net.mn",
        "co.uk", "ac.uk", "com.au", "co.jp", "com.cn",
    } &redef;

    ## Base domains that are never reported (reverse lookups, local names...).
    const dns_ignore_domains: set[string] = {
        "in-addr.arpa", "ip6.arpa",
    } &redef;
}

function dns_base_domain(q: string): string
    {
    local parts = split_string(q, /\./);
    local n = |parts|;

    if ( n <= 2 )
        return q;

    local last2 = parts[n-2] + "." + parts[n-1];

    if ( last2 in dns_multi_part_suffixes )
        return parts[n-3] + "." + last2;

    return last2;
    }

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count, original_query: string)
    {
    local src = c$id$orig_h;
    if ( ignored(src) || query == "" )
        return;

    local q = to_lower(query);
    local base = dns_base_domain(q);
    if ( base in dns_ignore_domains )
        return;

    local subd = "";
    if ( |q| > |base| + 1 )
        subd = q[0:|q| - |base| - 1];

    local max_label = 0;
    for ( _, lbl in split_string(subd, /\./) )
        if ( |lbl| > max_label )
            max_label = |lbl|;

    local ent = |subd| > 0 ? find_entropy(subd)$entropy : 0.0;
    # 16 = TXT, 10 = NULL
    local odd_type = ( qtype == 16 || qtype == 10 ) ? 1 : 0;

    local key: SumStats::Key = [$host=src, $str=base];
    SumStats::observe("thesis.dns.subd", key, [$str=subd]);
    SumStats::observe("thesis.dns.len", key, [$num=|subd|]);
    SumStats::observe("thesis.dns.label", key, [$num=max_label]);
    SumStats::observe("thesis.dns.ent", key, [$dbl=ent]);
    SumStats::observe("thesis.dns.type", key, [$num=odd_type]);

    if ( max_label >= dns_long_label_len )
        NOTICE([$note=DNS_Long_Label, $conn=c,
                $msg=fmt("%s queried a %d-character label under %s", src, max_label, base),
                $sub=q,
                $identifier=cat(src, base),
                $suppress_for=notice_suppress]);
    }

function make_dns_sumstats(w: interval)
    {
    local r_sub: SumStats::Reducer = [$stream="thesis.dns.subd", $apply=set(SumStats::UNIQUE)];
    local r_len: SumStats::Reducer = [$stream="thesis.dns.len", $apply=set(SumStats::AVERAGE)];
    local r_lab: SumStats::Reducer = [$stream="thesis.dns.label", $apply=set(SumStats::MAX)];
    local r_ent: SumStats::Reducer = [$stream="thesis.dns.ent", $apply=set(SumStats::AVERAGE)];
    local r_typ: SumStats::Reducer = [$stream="thesis.dns.type", $apply=set(SumStats::SUM)];

    SumStats::create([$name="thesis-dns-" + cat(w),
        $epoch=w,
        $reducers=set(r_sub, r_len, r_lab, r_ent, r_typ),
        $threshold=dns_unique_threshold[w],
        $threshold_val = function(key: SumStats::Key, result: SumStats::Result): double
        {
        return result["thesis.dns.subd"]$unique + 0.0;
        },
        $threshold_crossed = function[w](key: SumStats::Key, result: SumStats::Result)
        {
        NOTICE([$note=DNS_Tunnel, $src=key$host,
                $n=result["thesis.dns.subd"]$unique,
                $msg=fmt("%s: %d unique subdomains of %s within %s (avg len %.1f, max label %.0f)",
                         key$host, result["thesis.dns.subd"]$unique, key$str, w,
                         result["thesis.dns.len"]$average,
                         result["thesis.dns.label"]$max),
                $sub=fmt("window=%s domain=%s", w, key$str),
                $identifier=cat(key$host, key$str, w),
                $suppress_for=notice_suppress]);
        },
        $epoch_result = function[w](ts: time, key: SumStats::Key, result: SumStats::Result)
        {
        local u = result["thesis.dns.subd"]$unique + 0.0;
        log_feature(ts, "dns_tunnel", w, key$host, key$str, "unique_subdomains", u);
        log_feature(ts, "dns_tunnel", w, key$host, key$str, "approx_unique_bytes",
                    u * result["thesis.dns.len"]$average);
        log_feature(ts, "dns_tunnel", w, key$host, key$str, "max_label_len",
                    result["thesis.dns.label"]$max);
        log_feature(ts, "dns_tunnel", w, key$host, key$str, "mean_entropy",
                    result["thesis.dns.ent"]$average);
        log_feature(ts, "dns_tunnel", w, key$host, key$str, "txt_null_queries",
                    result["thesis.dns.type"]$sum);
        log_feature(ts, "dns_tunnel", w, key$host, key$str, "queries",
                    result["thesis.dns.subd"]$num + 0.0);
        }]);
    }

event zeek_init()
    {
    for ( w in dns_windows )
        make_dns_sumstats(w);
    }
