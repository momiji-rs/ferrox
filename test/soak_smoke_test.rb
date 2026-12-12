# frozen_string_literal: true

require_relative "test_helper"
require_relative "../script/soak"

class SoakSmokeTest < Minitest::Test
  def test_multiprocess_ractor_mixed_protocol_chaos_soak
    res = Ferrox::SoakHarness.run(
      duration: 3.0,
      chaos_interval: 0.9,
      mode: :ractor,
      processes: 2,
      workers: 2,
      tls: false,
      fork_worker: false,
      quiet: true
    )

    assert_equal [], res[:errors], "Soak errors: #{res[:errors].inspect}"
    assert_equal true, res[:passed]
    assert_operator res[:stats][:requests_total], :>, 20
    assert_equal 0, res[:stats][:in_flight_requests]
    assert_equal 0, res[:stats][:active_connections]
    assert_empty res[:leaked_tempfiles]
    assert_empty res[:orphaned_pids]
    assert_equal 0, res[:monotonic_violations]
    assert_operator res[:chaos][:phased_restarts], :>=, 1
    assert_operator res[:chaos][:scales], :>=, 1
    assert_operator res[:chaos][:live_checks], :>=, 3
    assert_operator res[:chaos][:ready_checks], :>=, 3
    assert_operator res[:chaos][:metrics_checks], :>=, 3
    assert_operator res[:metrics_seen][:h1], :>, 0
    assert_operator res[:metrics_seen][:h2c], :>, 0
    assert_operator res[:metrics_seen][:uploads], :>, 0
    assert_operator res[:metrics_seen][:rejected_413], :>, 0
    assert_operator res[:metrics_seen][:sse], :>, 0
    assert_operator res[:metrics_seen][:ws], :>, 0
    assert_operator res[:metrics_seen][:proxy_v2], :>, 0
  end

  def test_fork_worker_tls_alpn_h2_soak
    res = Ferrox::SoakHarness.run(
      duration: 2.5,
      chaos_interval: 0.8,
      mode: :ractor,
      processes: 2,
      workers: 1,
      tls: true,
      fork_worker: true,
      quiet: true
    )

    assert_equal [], res[:errors], "TLS fork_worker soak errors: #{res[:errors].inspect}"
    assert_equal true, res[:passed]
    assert_operator res[:stats][:requests_total], :>, 10
    assert_equal 0, res[:stats][:in_flight_requests]
    assert_equal 0, res[:stats][:active_connections]
    assert_empty res[:leaked_tempfiles]
    assert_empty res[:orphaned_pids]
    assert_equal 0, res[:monotonic_violations]
    assert_operator res[:chaos][:reforks], :>=, 1
    assert_equal true, res[:worker0_pid_preserved]
    assert_operator res[:metrics_seen][:tls_h1], :>, 0
    assert_operator res[:metrics_seen][:tls_h2], :>, 0
    assert_operator res[:metrics_seen][:tls_h3], :>, 0
    assert_operator res[:metrics_seen][:uploads], :>, 0
    assert_operator res[:metrics_seen][:rejected_413], :>, 0
  end
end
