##! Thesis detection package: common settings and the feature log.
##!
##! Every detector in this package does two things:
##!   1. raises a Notice when its metric crosses a threshold (online detection), and
##!   2. writes the metric value of EVERY key at the end of every window to
##!      thesis_features.log (even when below the threshold).
##!
##! (2) is what makes the evaluation rigorous: you record the traffic once and
##! can then test any threshold offline (analysis/evaluate.py sweep) without
##! re-running the attacks.

@load base/frameworks/sumstats
@load base/frameworks/notice

module Thesis;

export {
    redef enum Log::ID += { FEATURES_LOG };

    type Feature: record {
        ts:       time     &log;   ##< end of the window
        detector: string   &log;   ##< e.g. scan_port, ssh_fail, dns_tunnel, exfil
        window:   interval &log;   ##< length of the window
        src:      addr     &log;   ##< host the metric is about
        key:      string   &log &optional;  ##< second part of the key (dst, domain, ...)
        metric:   string   &log;   ##< metric name
        value:    double   &log;   ##< metric value
    };

    ## The same notice (same identifier) is not repeated within this time.
    ## Keep it short so that repeated runs of an experiment are all visible.
    const notice_suppress = 30sec &redef;

    ## Turn the feature log on/off.
    const log_features = T &redef;

    ## Only write feature rows whose value is at least this large (reduces volume).
    const feature_min_value = 1.0 &redef;

    ## Hosts that must never be treated as attack sources (e.g. the Zeek and
    ## ELK servers themselves, the DNS resolver when it forwards queries).
    const ignore_src: set[subnet] = {} &redef;

    ## Internal (protected) networks. If empty, Site::local_nets is used.
    const internal_nets: set[subnet] = {} &redef;

    ## Network knowledge (the "network information file" of Ring et al. 2018):
    ## internal hosts that exist, and the services they really offer.
    ## Generate both from a BENIGN capture with analysis/make_netinfo.py and
    ## load the result (netinfo.zeek) after this package.
    const live_hosts: set[addr] = {} &redef;
    const open_services: set[addr, port] = {} &redef;

    global log_feature: function(ts: time, detector: string, w: interval,
                                 src: addr, key: string, metric: string,
                                 value: double);
    global is_internal: function(a: addr): bool;
    global ignored: function(a: addr): bool;
}

event zeek_init() &priority=10
    {
    Log::create_stream(Thesis::FEATURES_LOG,
        [$columns=Feature, $path="thesis_features"]);
    }

function log_feature(ts: time, detector: string, w: interval, src: addr,
                     key: string, metric: string, value: double)
    {
    if ( ! log_features || value < feature_min_value )
        return;

    Log::write(Thesis::FEATURES_LOG, [$ts=ts, $detector=detector, $window=w,
                                      $src=src, $key=key, $metric=metric,
                                      $value=value]);
    }

function is_internal(a: addr): bool
    {
    if ( |internal_nets| > 0 )
        return a in internal_nets;
    return Site::is_local_addr(a);
    }

function ignored(a: addr): bool
    {
    return a in ignore_src;
    }
