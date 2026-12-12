//! RTCP into the RTP stream statistics.
//!
//! The interceptor handler hands every RTCP compound packet that crosses it, in either
//! direction, to [`RTCStatsAccumulator::on_rtcp_received`] / [`RTCStatsAccumulator::on_rtcp_sent`].
//! What each packet means for the stats is decided here, next to the accumulators it updates.

use std::time::Instant;

use rtcp::extended_report::DLRRReportBlock;
use rtcp::extended_report::EcnSummaryReportBlock;
use rtcp::extended_report::ExtendedReport;
use rtcp::extended_report::ReceiverReferenceTimeReportBlock;
use rtcp::header::FORMAT_CCFB;
use rtcp::header::PacketType;
use rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
use rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtcp::receiver_report::ReceiverReport;
use rtcp::reception_report::ReceptionReport;
use rtcp::sender_report::SenderReport;
use rtcp::source_description::SdesType;
use rtcp::source_description::SourceDescription;
use rtcp::transport_feedbacks::cc_feedback_report::CcFeedbackReport;
use rtcp::transport_feedbacks::ecn_feedback::EcnFeedback;
use rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack;

use super::RTCStatsAccumulator;

/// The reception report blocks a packet carries: an RR's, and an SR's too (RFC 3550 section
/// 6.4.1: a sender that also receives puts its report blocks in its SR).
fn reception_reports(packet: &dyn rtcp::Packet) -> &[ReceptionReport] {
  if let Some(rr) = packet.as_any().downcast_ref::<ReceiverReport>() {
    &rr.reports
  } else if let Some(sr) = packet.as_any().downcast_ref::<SenderReport>() {
    &sr.reports
  } else {
    &[]
  }
}

/// Whether the packet is RFC 8888 congestion control feedback (PT 205, FMT 11).
fn is_ccfb(packet: &dyn rtcp::Packet) -> bool {
  let header = packet.header();
  header.packet_type == PacketType::TransportSpecificFeedback
    && header.count == FORMAT_CCFB
}

impl RTCStatsAccumulator {
  /// Counts an incoming RTCP compound packet.
  ///
  /// * A sender report describes the remote sender of one of our inbound streams (the
  ///   remote-outbound object).
  /// * A reception report block, in an RR or an SR, describes how the remote receives one of
  ///   our outbound streams (the remote-inbound object): loss, jitter, and a round trip time
  ///   when it echoes one of our sender reports.
  /// * NACK, PLI and FIR are feedback about one of our outbound streams.
  /// * An XR DLRR sub-block (RFC 3611 section 4.5) answers a receiver reference time we sent
  ///   for one of our inbound streams: the remote-outbound object's round trip time.
  /// * An RFC 8888 report block describes, packet by packet, how the remote received one of
  ///   our outbound streams: ECN marks, losses and recoveries (the remote-inbound object).
  pub(crate) fn on_rtcp_received(
    &mut self,
    packets: &[Box<dyn rtcp::Packet>],
    now: Instant,
  ) {
    // The CNAMEs the compound packet names, first: the ECN reports in it are attributed to
    // their sender's CNAME (RFC 6679 section 7.2.1), whatever the order of the packets.
    for packet in packets {
      if let Some(sdes) = packet.as_any().downcast_ref::<SourceDescription>() {
        for chunk in &sdes.chunks {
          if let Some(item) = chunk
            .items
            .iter()
            .find(|item| item.sdes_type == SdesType::SdesCname)
          {
            let remote_cname_of = &mut self.media_cold_mut().remote_cname_of;
            if let Some(existing) = remote_cname_of.get(&chunk.source)
              && existing.as_bytes() == item.text.as_ref()
            {
              continue;
            }
            if remote_cname_of.len() < 1024
              || remote_cname_of.contains_key(&chunk.source)
            {
              remote_cname_of.insert(
                chunk.source,
                String::from_utf8_lossy(&item.text).into_owned(),
              );
            }
          }
        }
      }
    }
    // RFC 6679 section 7.2.3: under the leap of faith, a receiver report that does not
    // report on a stream (or reports everything lost) shows no reception of it; the
    // stream's validation waits for a second such report in a row. A report that is full
    // (31 blocks) may have left the stream for the next one, and says nothing.
    let report_count = packets
      .iter()
      .filter(|packet| {
        let any = packet.as_any();
        (any.is::<ReceiverReport>() || any.is::<SenderReport>())
          && reception_reports(packet.as_ref()).len() < 31
      })
      .count();
    if report_count > 0 {
      let transport = self.active_transport();
      *self
        .media_cold_mut()
        .reception_report_packets
        .entry(transport)
        .or_default() += report_count as u64;
      if self
        .outbound_rtp_streams
        .values()
        .any(|stream| stream.ecn_validation.is_some())
      {
        for (ssrc, stream) in self.outbound_rtp_streams.iter_mut() {
          if let Some(validation) = stream.ecn_validation.as_deref_mut() {
            let was_reported = packets.iter().any(|packet| {
              let any = packet.as_any();
              (any.is::<ReceiverReport>() || any.is::<SenderReport>()) && {
                let blocks = reception_reports(packet.as_ref());
                blocks.len() < 31
                  && blocks
                    .iter()
                    .any(|r| r.fraction_lost < 255 && r.ssrc == *ssrc)
              }
            });
            if was_reported {
              validation.on_reception_reported();
            } else {
              validation.on_report_without_reception(now);
            }
          }
        }
      }
    }
    // RFC 6679 section 7.2.1: a reception report about a stream that is initiating ECN,
    // in a compound packet with no ECN report about it, ends the initiation when it shows
    // more than three probes should have arrived (the receiver does not do ECN feedback).
    let ecn_reported: Vec<u32> = packets
      .iter()
      .flat_map(|packet| {
        let feedback = packet
          .as_any()
          .downcast_ref::<EcnFeedback>()
          .map(|f| f.media_ssrc);
        let summaries: Vec<u32> = packet
          .as_any()
          .downcast_ref::<ExtendedReport>()
          .map(|xr| {
            xr.reports
              .iter()
              .filter_map(|b| {
                b.as_any().downcast_ref::<EcnSummaryReportBlock>()
              })
              .flat_map(|b| b.reports.iter().map(|r| r.ssrc))
              .collect()
          })
          .unwrap_or_default();
        feedback.into_iter().chain(summaries)
      })
      .collect();
    for report in packets.iter().flat_map(|p| reception_reports(p.as_ref())) {
      if !ecn_reported.contains(&report.ssrc)
        && let Some(stream) = self.outbound_rtp_streams.get_mut(&report.ssrc)
        && !stream.ccfb_negotiated
        && let Some(validation) = stream.ecn_validation.as_deref_mut()
      {
        validation
          .on_reception_report_without_ecn(now, report.last_sequence_number);
      }
    }

    // The sender reports first, wherever they stand in the compound packet: a sender
    // report ends the round trip time its stream had (webrtc-stats 8.10: none "if the
    // latest SR does not contain the DLRR report block"), and the DLRR block that came
    // with it, before or after it in the compound, gives the new one below.
    for packet in packets {
      // RFC 7164 section 5.1: the timestamps of a sender report from near a leap second
      // are ignored (its counts are not timestamps and are taken).
      if let Some(sr) = packet.as_any().downcast_ref::<SenderReport>()
        && let Some(stream) = self.inbound_rtp_streams.get_mut(&sr.ssrc)
      {
        if shared::time::near_leap_second(sr.ntp_time) {
          stream.on_rtcp_sr_counts(
            u64::from(sr.packet_count),
            u64::from(sr.octet_count),
          );
        } else {
          stream.on_rtcp_sr_received(
            u64::from(sr.packet_count),
            u64::from(sr.octet_count),
            sr.ntp_time,
            now,
          );
          stream.on_rtcp_sr_rtp_time(sr.rtp_time);
        }
      }
    }

    for packet in packets {
      let packet = packet.as_ref();
      if is_ccfb(packet) {
        self.transport.on_ccfb_received();
      }

      if let Some(ccfb) = packet.as_any().downcast_ref::<CcFeedbackReport>() {
        let reporter = self
          .media_cold
          .as_ref()
          .and_then(|m| m.remote_cname_of.get(&ccfb.sender_ssrc))
          .map(String::as_str);
        for block in &ccfb.report_blocks {
          if let Some(stream) =
            self.outbound_rtp_streams.get_mut(&block.media_ssrc)
          {
            stream.on_ccfb_block_received(block, now, reporter);
          }
        }
      }

      for report in reception_reports(packet) {
        if let Some(stream) = self.outbound_rtp_streams.get_mut(&report.ssrc) {
          stream.on_receiver_report(report, now);
        }
      }

      if let Some(xr) = packet.as_any().downcast_ref::<ExtendedReport>() {
        for block in &xr.reports {
          let Some(dlrr) = block.as_any().downcast_ref::<DLRRReportBlock>()
          else {
            continue;
          };
          for sub in &dlrr.reports {
            // A sub-block names the SSRC our reference time came from, which is the
            // SSRC our receiver reports about the stream are sent from.
            if let Some(stream) = self
              .inbound_rtp_streams
              .values_mut()
              .find(|s| s.receiver_ssrc == Some(sub.ssrc))
            {
              stream.on_dlrr_received(sub.last_rr, sub.dlrr, now);
            }
          }
        }
      }

      if let Some(nack) = packet.as_any().downcast_ref::<TransportLayerNack>()
        && let Some(stream) =
          self.outbound_rtp_streams.get_mut(&nack.media_ssrc)
      {
        stream.on_nack_received();
      }

      // RFC 6679 sections 5.1 and 5.2: the receiver's ECN counters about one of our
      // outbound streams. An XR ECN Summary Report carries no sequence number; the
      // reception report about the same SSRC in the compound packet gives it.
      if let Some(feedback) = packet.as_any().downcast_ref::<EcnFeedback>() {
        let reporter = self
          .media_cold
          .as_ref()
          .and_then(|m| m.remote_cname_of.get(&feedback.sender_ssrc))
          .map(String::as_str);
        if let Some(stream) =
          self.outbound_rtp_streams.get_mut(&feedback.media_ssrc)
        {
          stream.on_ecn_counters_received(
            feedback.extended_highest_sequence_number,
            feedback.counters,
            now,
            reporter,
          );
        }
      }
      if let Some(xr) = packet.as_any().downcast_ref::<ExtendedReport>() {
        let reporter = self
          .media_cold
          .as_ref()
          .and_then(|m| m.remote_cname_of.get(&xr.sender_ssrc))
          .map(String::as_str);
        let summaries = xr
          .reports
          .iter()
          .filter_map(|block| {
            block.as_any().downcast_ref::<EcnSummaryReportBlock>()
          })
          .flat_map(|block| &block.reports);
        for summary in summaries {
          let highest = packets
            .iter()
            .flat_map(|p| reception_reports(p.as_ref()))
            .find(|report| report.ssrc == summary.ssrc)
            .map(|report| report.last_sequence_number);
          if let Some(highest) = highest
            && let Some(stream) =
              self.outbound_rtp_streams.get_mut(&summary.ssrc)
          {
            stream.on_ecn_counters_received(
              highest,
              summary.counters,
              now,
              reporter,
            );
          }
        }
      }

      if let Some(pli) = packet.as_any().downcast_ref::<PictureLossIndication>()
        && let Some(stream) = self.outbound_rtp_streams.get_mut(&pli.media_ssrc)
      {
        stream.on_pli_received();
      }

      if let Some(fir) = packet.as_any().downcast_ref::<FullIntraRequest>() {
        for entry in &fir.fir {
          if let Some(stream) = self.outbound_rtp_streams.get_mut(&entry.ssrc) {
            stream.on_fir_received();
          }
        }
      }
    }
  }

  /// Counts an outgoing RTCP compound packet.
  ///
  /// * A sender report for one of our outbound streams is remembered, so the reception report
  ///   that echoes it gives a round trip time.
  /// * A reception report block, in an RR or an SR, is what we tell the remote sender about
  ///   one of our inbound streams: its cumulative loss and jitter are the inbound object's.
  /// * NACK, PLI and FIR are feedback we send about one of our inbound streams.
  /// * An XR receiver reference time block (RFC 3611 section 4.4) is remembered for the
  ///   inbound stream whose receiver reports come from the same SSRC, so the DLRR that
  ///   echoes it gives a round trip time.
  /// * An RFC 8888 report block we send about one of our inbound streams counts the packets
  ///   it reports lost, and later recovered.
  pub(crate) fn on_rtcp_sent(
    &mut self,
    packets: &[Box<dyn rtcp::Packet>],
    now: Instant,
  ) {
    for packet in packets {
      let packet = packet.as_ref();
      if is_ccfb(packet) {
        self.transport.on_ccfb_sent();
      }

      if let Some(ccfb) = packet.as_any().downcast_ref::<CcFeedbackReport>() {
        for block in &ccfb.report_blocks {
          if let Some(stream) =
            self.inbound_rtp_streams.get_mut(&block.media_ssrc)
          {
            stream.on_ccfb_block_sent(block);
          }
        }
      }

      if let Some(sr) = packet.as_any().downcast_ref::<SenderReport>()
        && let Some(stream) = self.outbound_rtp_streams.get_mut(&sr.ssrc)
      {
        stream.on_sender_report_sent(sr.ntp_time, now);
      }

      let reporter_ssrc = packet
        .as_any()
        .downcast_ref::<ReceiverReport>()
        .map(|rr| rr.ssrc)
        .or_else(|| {
          packet
            .as_any()
            .downcast_ref::<SenderReport>()
            .map(|sr| sr.ssrc)
        });
      for report in reception_reports(packet) {
        if let Some(stream) = self.inbound_rtp_streams.get_mut(&report.ssrc) {
          stream.on_rtcp_rr_generated(
            i64::from(report.cumulative_lost()),
            report.jitter,
          );
          stream.receiver_ssrc = reporter_ssrc;
        }
      }

      if let Some(xr) = packet.as_any().downcast_ref::<ExtendedReport>() {
        for block in &xr.reports {
          if let Some(rrtr) = block
            .as_any()
            .downcast_ref::<ReceiverReferenceTimeReportBlock>()
            && let Some(stream) = self
              .inbound_rtp_streams
              .values_mut()
              .find(|s| s.receiver_ssrc == Some(xr.sender_ssrc))
          {
            stream
              .on_reference_time_sent((rrtr.ntp_timestamp >> 16) as u32, now);
          }
        }
      }

      if let Some(nack) = packet.as_any().downcast_ref::<TransportLayerNack>()
        && let Some(stream) = self.inbound_rtp_streams.get_mut(&nack.media_ssrc)
      {
        stream.on_nack_sent();
      }

      if let Some(pli) = packet.as_any().downcast_ref::<PictureLossIndication>()
        && let Some(stream) = self.inbound_rtp_streams.get_mut(&pli.media_ssrc)
      {
        stream.on_pli_sent();
      }

      if let Some(fir) = packet.as_any().downcast_ref::<FullIntraRequest>() {
        for entry in &fir.fir {
          if let Some(stream) = self.inbound_rtp_streams.get_mut(&entry.ssrc) {
            stream.on_fir_sent();
          }
        }
      }
    }
  }

  /// Zero-allocation fast path for [`Self::on_rtcp_received`] on validated compound RTCP
  /// packets containing only `SR | RR | SDES | XR(RRTR/DLRR)`.
  pub(crate) fn on_raw_rtcp_received(&mut self, wire: &[u8], now: Instant) {
    use interceptor::rtcp_wire;

    // Pass 1: SDES CNAMEs + report_count (< 31 blocks) + Sender Reports (before DLRR).
    let mut report_count: u64 = 0;
    rtcp_wire::for_each_subpacket(wire, |sub| match sub.pt {
      rtcp_wire::PT_SDES => {
        rtcp_wire::for_each_sdes_item(sub, |source, item_type, text| {
          if item_type == rtcp_wire::SDES_CNAME {
            let remote_cname_of = &mut self.media_cold_mut().remote_cname_of;
            if let Some(existing) = remote_cname_of.get(&source)
              && existing.as_bytes() == text
            {
              return;
            }
            if remote_cname_of.len() < 1024
              || remote_cname_of.contains_key(&source)
            {
              remote_cname_of
                .insert(source, String::from_utf8_lossy(text).into_owned());
            }
          }
        });
      }
      rtcp_wire::PT_SR => {
        if sub.count < 31 {
          report_count += 1;
        }
        if let Some(sr) = rtcp_wire::parse_sr_header(sub.body)
          && let Some(stream) = self.inbound_rtp_streams.get_mut(&sr.ssrc)
        {
          if shared::time::near_leap_second(sr.ntp_time) {
            stream.on_rtcp_sr_counts(
              u64::from(sr.packet_count),
              u64::from(sr.octet_count),
            );
          } else {
            stream.on_rtcp_sr_received(
              u64::from(sr.packet_count),
              u64::from(sr.octet_count),
              sr.ntp_time,
              now,
            );
            stream.on_rtcp_sr_rtp_time(sr.rtp_time);
          }
        }
      }
      rtcp_wire::PT_RR if sub.count < 31 => {
        report_count += 1;
      }
      _ => {}
    });

    let has_ecn_validation = self
      .outbound_rtp_streams
      .values()
      .any(|stream| stream.ecn_validation.is_some());

    if report_count > 0 {
      let transport = self.active_transport();
      *self
        .media_cold_mut()
        .reception_report_packets
        .entry(transport)
        .or_default() += report_count;
      if has_ecn_validation {
        for (ssrc, stream) in self.outbound_rtp_streams.iter_mut() {
          if let Some(validation) = stream.ecn_validation.as_deref_mut() {
            let mut was_reported = false;
            rtcp_wire::for_each_subpacket(wire, |sub| {
              if !was_reported
                && matches!(sub.pt, rtcp_wire::PT_SR | rtcp_wire::PT_RR)
                && sub.count < 31
              {
                rtcp_wire::for_each_report_block(sub, |r| {
                  if r.fraction_lost < 255 && r.ssrc == *ssrc {
                    was_reported = true;
                  }
                });
              }
            });
            if was_reported {
              validation.on_reception_reported();
            } else {
              validation.on_report_without_reception(now);
            }
          }
        }
      }
    }

    // Pass 2: reception report blocks (and ECN initiation check when active) + XR DLRR.
    rtcp_wire::for_each_subpacket(wire, |sub| match sub.pt {
      rtcp_wire::PT_SR | rtcp_wire::PT_RR => {
        rtcp_wire::for_each_report_block(sub, |report| {
          if let Some(stream) = self.outbound_rtp_streams.get_mut(&report.ssrc)
          {
            if has_ecn_validation
              && !stream.ccfb_negotiated
              && let Some(validation) = stream.ecn_validation.as_deref_mut()
            {
              validation.on_reception_report_without_ecn(
                now,
                report.last_sequence_number,
              );
            }
            stream.on_receiver_report(&report, now);
          }
        });
      }
      rtcp_wire::PT_XR => {
        rtcp_wire::for_each_xr_block(
          sub,
          |_, _| {},
          |_sender_ssrc, ssrc, last_rr, dlrr| {
            if let Some(stream) = self
              .inbound_rtp_streams
              .values_mut()
              .find(|s| s.receiver_ssrc == Some(ssrc))
            {
              stream.on_dlrr_received(last_rr, dlrr, now);
            }
          },
        );
      }
      _ => {}
    });
  }

  /// Zero-allocation fast path for [`Self::on_rtcp_sent`] on serialized regular compound RTCP
  /// packets (`SR | RR | SDES | XR(RRTR/DLRR)`).
  pub(crate) fn on_raw_rtcp_sent(&mut self, wire: &[u8], now: Instant) {
    use interceptor::rtcp_wire;

    rtcp_wire::for_each_subpacket(wire, |sub| match sub.pt {
      rtcp_wire::PT_SR => {
        if let Some(sr) = rtcp_wire::parse_sr_header(sub.body) {
          if let Some(stream) = self.outbound_rtp_streams.get_mut(&sr.ssrc) {
            stream.on_sender_report_sent(sr.ntp_time, now);
          }
          rtcp_wire::for_each_report_block(sub, |report| {
            if let Some(stream) = self.inbound_rtp_streams.get_mut(&report.ssrc)
            {
              stream.on_rtcp_rr_generated(
                i64::from(report.cumulative_lost()),
                report.jitter,
              );
              stream.receiver_ssrc = Some(sr.ssrc);
            }
          });
        }
      }
      rtcp_wire::PT_RR => {
        if let Some(reporter_ssrc) = rtcp_wire::parse_ssrc(sub.body) {
          rtcp_wire::for_each_report_block(sub, |report| {
            if let Some(stream) = self.inbound_rtp_streams.get_mut(&report.ssrc)
            {
              stream.on_rtcp_rr_generated(
                i64::from(report.cumulative_lost()),
                report.jitter,
              );
              stream.receiver_ssrc = Some(reporter_ssrc);
            }
          });
        }
      }
      rtcp_wire::PT_XR => {
        rtcp_wire::for_each_xr_block(
          sub,
          |xr_sender_ssrc, ntp_timestamp| {
            if let Some(stream) = self
              .inbound_rtp_streams
              .values_mut()
              .find(|s| s.receiver_ssrc == Some(xr_sender_ssrc))
            {
              stream.on_reference_time_sent((ntp_timestamp >> 16) as u32, now);
            }
          },
          |_, _, _, _| {},
        );
      }
      _ => {}
    });
  }
}
