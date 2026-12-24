# Zeek's default scripts plus what tw-ingest reads.
@load policy/protocols/conn/community-id-logging
@load policy/protocols/conn/vlan-logging
@load policy/protocols/ssl/ssl-log-ext
@load policy/misc/capture-loss
@load policy/misc/stats
redef LogAscii::use_json = T;
redef Log::default_rotation_interval = 1hr;
redef CaptureLoss::watch_interval = 5min;
