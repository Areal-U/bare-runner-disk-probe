"""Read the three private production registrations before admitting a successor of S5."""
import owner
import recovery210 as cold
import retry210 as spent
import s5_recovery210 as s5


def fixed_terms(ticket, ack):
    end = '2026-12-06T09:00:00Z'
    until = '2027-01-05T09:00:00Z'
    owner.require(all(r.get('expires_at') == end and r.get('storage_valid_until') == until and
                      type(r.get('pickup_reserve_seconds')) is int and r['pickup_reserve_seconds'] == 10800
                      for r in (ticket, ack)) and ack.get('valid_until') == end,
                  'Changed owner pickup or protected storage window')


def producer_holder(ticket, ack):
    nonce = ticket['registration_nonce']
    owner.require(nonce == ack['registration_nonce'] and ticket['collector_ack_asset_id'] in ('lookup', s5.ACK)
                  and ticket['collector_ack_sha'] == s5.ACK_SHA, 'Wrong S5 producer acknowledgement or nonce')
    holder = owner.holder_fields(s5.HEAD, s5.GENESIS, s5.RUN, s5.TICKET, s5.TICKET_SHA, s5.ACK, s5.ACK_SHA, nonce)
    holder.update(owner.claim_lineage(cold.SELECTOR, s5.HEAD))
    raw = owner.encode(holder)
    owner.require(len(raw) == s5.CLAIM_BYTES and owner.sha(raw) == s5.CLAIM_SHA,
                  'Reconstructed S5 producer claim differs from the physical original')
    return holder


def verify_lineage(api, release, run):
    first = cold.physical_origin(api)
    second = cold.physical_origin(api, spent.RUN, spent.HEAD)
    cold_ticket, _, _ = cold.origin_owner(api, release, first)
    spent_ticket, _ = spent.consumed_owner(api, release, second)
    start, end = owner.instant(run['created_at']), owner.instant(run['updated_at'])
    owner.require((run['id'], run['run_attempt'], run['head_sha'], run['status'], run['conclusion']) ==
                  (s5.RUN, 1, s5.HEAD, 'completed', 'failure') and
                  owner.instant(first['updated_at']) <= owner.instant(second['created_at']) <=
                  owner.instant(second['updated_at']) <= start <= end, 'Wrong sequence of production attempts')
    _, ticket = owner.doc(api, release, owner.ticket_name(s5.HEAD, cold.SELECTOR), s5.TICKET, s5.TICKET_SHA, start)
    _, ack = owner.doc(api, release, f"{owner.CAMPAIGN}-ack-{ticket['registration_nonce']}.json", s5.ACK, s5.ACK_SHA, start)
    owner.validate_route(ticket, ack, head=s5.HEAD, genesis=s5.GENESIS, created=start, now=end, resume=cold.SELECTOR)
    fixed_terms(ticket, ack)
    _, claim = owner.doc(api, release, owner.claim_name(cold.SELECTOR, head=s5.HEAD),
                         s5.CLAIM, s5.CLAIM_SHA, end, producer_claim=True)
    owner.require(owner.encode(claim) == owner.encode(producer_holder(ticket, ack)) and
                  len({r['registration_nonce'] for r in (cold_ticket, spent_ticket, ticket)}) == 3,
                  'S5 producer does not own a separate immutable registration')
    return ticket, ack, claim


def before_claim(api, release, ticket, ack, ticket_id, ticket_sha, ack_id, created):
    prior = s5.verify_origin(api, release)
    closed = owner.instant(prior['updated_at'])
    expected = ((ticket_id, owner.ticket_name(ticket['head'], s5.SELECTOR), ticket_sha),
                (ack_id, f"{owner.CAMPAIGN}-ack-{ticket['registration_nonce']}.json", ticket['collector_ack_sha']))
    for asset, name, digest in expected:
        rows = [r for r in release['assets'] if r['name'] == name]
        owner.require(len(rows) == 1 and (rows[0]['id'], rows[0]['state'], rows[0]['digest']) ==
                      (asset,'uploaded','sha256:'+digest) and owner.owner_account(rows[0]['uploader']) and
                      closed <= owner.instant(rows[0]['created_at']) <= created,
                      'S5 requires unique independent original assets after #66 closed')
    owner.require(closed <= owner.instant(ack['observed_at']) <= owner.instant(ticket['issued_at']) <= created and
                  not {ticket_id, ack_id}.intersection((cold.ACK, cold.TICKET, spent.ACK, spent.TICKET, s5.ACK, s5.TICKET)),
                  'S5 requires fresh independent owner documents issued after #66 closed')
    # A reused nonce would collide with the still-present historical ACK of the same exact name.
