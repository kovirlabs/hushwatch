# Zeek's default scripts plus what tw-ingest reads.
@load policy/protocols/conn/community-id-logging
@load policy/protocols/conn/vlan-logging
@load policy/protocols/conn/mac-logging
@load policy/protocols/ssl/ssl-log-ext
@load policy/misc/capture-loss
@load policy/misc/stats
redef LogAscii::use_json = T;
# After a crash, keep the logs that were being written. Without this Zeek
# starts them over and what was in them is gone.
redef LogAscii::enable_leftover_log_rotation = T;
redef Log::default_rotation_interval = 1hr;
redef CaptureLoss::watch_interval = 5min;
