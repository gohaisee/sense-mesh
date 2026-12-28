//! Mathematical privacy rings (`Private`, `Group`, `Public`) and fail-closed ACL checks.
//!
//! Every gossip transfer, shared payload fetch, directory lookup, and 2-hop graph traversal
//! must pass through [`ScopePolicy`]. Unknown or malformed scope tags fail closed.

use core::fmt;

/// Unique identifier for an agent in a [`crate::SenseMesh`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct AgentId(pub u32);

impl fmt::Display for AgentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "agent:{}", self.0)
    }
}

/// Identifier for a team, faction, service domain, or branch.
///
/// Values `0..=65533` are valid group IDs; `0xFFFE` and `0xFFFF` are reserved wire sentinels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct GroupId(pub u16);

impl GroupId {
    /// Wire sentinel reserved for `Scope::Public`.
    pub const WIRE_PUBLIC: u16 = 0xFFFE;
    /// Wire sentinel reserved for `Scope::Private`.
    pub const WIRE_PRIVATE: u16 = 0xFFFF;
    /// Maximum usable group identifier (`65533`).
    pub const MAX_VALID: u16 = 0xFFFD;

    /// Construct a validated group ID, returning `None` for reserved wire sentinels.
    #[inline]
    pub const fn new(raw: u16) -> Option<Self> {
        if raw <= Self::MAX_VALID {
            Some(Self(raw))
        } else {
            None
        }
    }
}

impl fmt::Display for GroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "group:{}", self.0)
    }
}

/// Access control ring embedded directly inside every 40-byte gossip envelope header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Confined to the origin agent's private L1 memory. Never gossips and never enters shared storage.
    Private,
    /// Shared exclusively among members of the specified group.
    Group(GroupId),
    /// Freely gossiped across all agents in the mesh.
    Public,
}

impl Scope {
    pub const TAG_PRIVATE: u8 = 0;
    pub const TAG_GROUP: u8 = 1;
    pub const TAG_PUBLIC: u8 = 2;

    /// Encode scope into `(2-bit tag, 16-bit group wire field)`.
    #[inline]
    pub const fn to_wire(self) -> (u8, u16) {
        match self {
            Self::Private => (Self::TAG_PRIVATE, GroupId::WIRE_PRIVATE),
            Self::Group(g) => (Self::TAG_GROUP, g.0),
            Self::Public => (Self::TAG_PUBLIC, GroupId::WIRE_PUBLIC),
        }
    }

    /// Decode scope from wire bits. Fails closed (`None`) on any reserved or invalid combination.
    #[inline]
    pub const fn from_wire(tag: u8, group_raw: u16) -> Option<Self> {
        match tag {
            Self::TAG_PRIVATE => {
                if group_raw == GroupId::WIRE_PRIVATE {
                    Some(Self::Private)
                } else {
                    None
                }
            }
            Self::TAG_GROUP => {
                if group_raw <= GroupId::MAX_VALID {
                    Some(Self::Group(GroupId(group_raw)))
                } else {
                    None
                }
            }
            Self::TAG_PUBLIC => {
                if group_raw == GroupId::WIRE_PUBLIC {
                    Some(Self::Public)
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

/// Compact identity record for an agent (primary group plus optional secondary groups).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentIdentity {
    pub id: AgentId,
    pub primary_group: GroupId,
    extra_groups: Option<Box<[GroupId]>>,
}

impl AgentIdentity {
    #[inline]
    pub fn new(id: AgentId, primary_group: GroupId) -> Self {
        Self {
            id,
            primary_group,
            extra_groups: None,
        }
    }

    /// Attach additional group memberships (for example, cross-functional agents).
    pub fn with_extra_groups(mut self, groups: &[GroupId]) -> Self {
        if !groups.is_empty() {
            let mut list: Vec<GroupId> = groups
                .iter()
                .copied()
                .filter(|&g| g != self.primary_group && g.0 <= GroupId::MAX_VALID)
                .collect();
            list.sort_unstable();
            list.dedup();
            if !list.is_empty() {
                self.extra_groups = Some(list.into_boxed_slice());
            }
        }
        self
    }

    /// Attach an additional group membership in-place.
    pub fn add_group(&mut self, group: GroupId) {
        if group.0 > GroupId::MAX_VALID || self.is_member(group) {
            return;
        }
        let mut list: Vec<GroupId> = self.extra_groups().to_vec();
        list.push(group);
        list.sort_unstable();
        list.dedup();
        self.extra_groups = Some(list.into_boxed_slice());
    }

    /// Return any secondary group memberships.
    #[inline]
    pub fn extra_groups(&self) -> &[GroupId] {
        self.extra_groups.as_deref().unwrap_or(&[])
    }

    /// Fail-closed group membership check.
    #[inline]
    pub fn is_member(&self, group: GroupId) -> bool {
        if group.0 > GroupId::MAX_VALID {
            return false;
        }
        if self.primary_group == group {
            return true;
        }
        match self.extra_groups.as_deref() {
            Some(extra) => extra.binary_search(&group).is_ok(),
            None => false,
        }
    }
}

/// Fail-closed authorization policy enforced across gossip, storage, and 2-hop graph recall.
pub struct ScopePolicy;

impl ScopePolicy {
    /// Check whether `reader` may read a fact authored by `origin` under `scope`.
    #[inline]
    pub fn can_read(reader: &AgentIdentity, origin: AgentId, scope: Scope) -> bool {
        match scope {
            Scope::Private => reader.id == origin,
            Scope::Group(gid) => reader.is_member(gid),
            Scope::Public => true,
        }
    }

    /// Check whether `sender` may transmit an envelope with `(origin, scope)` to `receiver`.
    ///
    /// `Scope::Private` is unconditionally forbidden on the gossip wire even if `sender == receiver`.
    #[inline]
    pub fn can_gossip_to(
        sender: &AgentIdentity,
        receiver: &AgentIdentity,
        _origin: AgentId,
        scope: Scope,
    ) -> bool {
        match scope {
            Scope::Private => false,
            Scope::Group(gid) => sender.is_member(gid) && receiver.is_member(gid),
            Scope::Public => true,
        }
    }

    /// Check whether `reader` may traverse to a 2-hop associative neighbor with `(origin, scope)`.
    #[inline]
    pub fn can_traverse_2hop(reader: &AgentIdentity, _origin: AgentId, scope: Scope) -> bool {
        match scope {
            Scope::Private => false,
            Scope::Group(gid) => reader.is_member(gid),
            Scope::Public => true,
        }
    }
}

/// Runtime audit counters verifying active enforcement of privacy rings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScopeAudit {
    pub blocked_gossip: u64,
    pub blocked_queries: u64,
    pub blocked_2hop: u64,
    pub blocked_payload_fetches: u64,
}

impl ScopeAudit {
    #[inline]
    pub fn total_blocked(&self) -> u64 {
        self.blocked_gossip
            + self.blocked_queries
            + self.blocked_2hop
            + self.blocked_payload_fetches
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn scope_wire_roundtrip_and_fail_closed() {
        for scope in [Scope::Private, Scope::Group(GroupId(0)), Scope::Group(GroupId(42)), Scope::Public] {
            let (tag, raw) = scope.to_wire();
            assert_eq!(Scope::from_wire(tag, raw), Some(scope));
        }
        // Reserved or mismatched wire combinations must fail closed.
        assert_eq!(Scope::from_wire(3, 0), None);
        assert_eq!(Scope::from_wire(Scope::TAG_PRIVATE, 0), None);
        assert_eq!(Scope::from_wire(Scope::TAG_PUBLIC, 0), None);
        assert_eq!(Scope::from_wire(Scope::TAG_GROUP, GroupId::WIRE_PRIVATE), None);
        assert_eq!(Scope::from_wire(Scope::TAG_GROUP, GroupId::WIRE_PUBLIC), None);
    }

    #[test]
    fn scope_policy_enforces_all_three_rings() {
        let a = AgentIdentity::new(AgentId(1), GroupId(0));
        let b = AgentIdentity::new(AgentId(2), GroupId(0));
        let c = AgentIdentity::new(AgentId(3), GroupId(1));
        let bridge = AgentIdentity::new(AgentId(4), GroupId(1)).with_extra_groups(&[GroupId(0)]);

        // Private: readable only by origin, never gossiped, never 2-hop traversed.
        assert!(ScopePolicy::can_read(&a, AgentId(1), Scope::Private));
        assert!(!ScopePolicy::can_read(&b, AgentId(1), Scope::Private));
        assert!(!ScopePolicy::can_gossip_to(&a, &a, AgentId(1), Scope::Private));
        assert!(!ScopePolicy::can_gossip_to(&a, &b, AgentId(1), Scope::Private));
        assert!(!ScopePolicy::can_traverse_2hop(&a, AgentId(1), Scope::Private));

        // Group: strictly restricted to members.
        assert!(ScopePolicy::can_read(&b, AgentId(1), Scope::Group(GroupId(0))));
        assert!(!ScopePolicy::can_read(&c, AgentId(1), Scope::Group(GroupId(0))));
        assert!(ScopePolicy::can_gossip_to(&a, &b, AgentId(1), Scope::Group(GroupId(0))));
        assert!(!ScopePolicy::can_gossip_to(&a, &c, AgentId(1), Scope::Group(GroupId(0))));
        assert!(!ScopePolicy::can_gossip_to(&c, &b, AgentId(1), Scope::Group(GroupId(0))));
        assert!(ScopePolicy::can_gossip_to(&a, &bridge, AgentId(1), Scope::Group(GroupId(0))));
        assert!(!ScopePolicy::can_gossip_to(&bridge, &c, AgentId(1), Scope::Group(GroupId(0))));

        // Public: readable and gossipable everywhere.
        assert!(ScopePolicy::can_read(&c, AgentId(1), Scope::Public));
        assert!(ScopePolicy::can_gossip_to(&a, &c, AgentId(1), Scope::Public));
        assert!(ScopePolicy::can_traverse_2hop(&c, AgentId(1), Scope::Public));
    }
}
