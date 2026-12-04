-------------------- MODULE SecuraDisclosure --------------------
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    KeyA,
    KeyB,
    ReadLimit,
    Expiry,
    PublicField,
    SecretField

Keys == {KeyA, KeyB}
Fields == {PublicField, SecretField}
NoRecord == "no-record"
NoVersion == 0

ASSUME
    /\ KeyA # KeyB
    /\ ReadLimit = 1
    /\ Expiry > 0
    /\ PublicField # SecretField

VARIABLES
    running,
    clock,
    teamActive,
    sharerMember,
    recipientMember,
    sharerActive,
    recipientActive,
    grantActive,
    shareState,
    headVersion,
    pinnedVersionAvailable,
    pinnedDigestValid,
    shareVersionAtCommit,
    everCommitted,
    commitReceiptCount,
    commitAuditCount,
    shareGrantCharge,
    readCount,
    readRecords,
    readVersions,
    readFields,
    readDigestValid,
    readShareActiveAtRelease,
    readTeamActiveAtRelease,
    readMembersActiveAtRelease,
    readGrantActiveAtRelease,
    readPrincipalsActiveAtRelease,
    readBeforeExpiry,
    delivered,
    readReceiptCount,
    readAuditCount,
    denialObserved

vars == <<
    running, clock, teamActive, sharerMember, recipientMember,
    sharerActive, recipientActive, grantActive, shareState, headVersion,
    pinnedVersionAvailable, pinnedDigestValid, shareVersionAtCommit,
    everCommitted, commitReceiptCount, commitAuditCount, shareGrantCharge,
    readCount, readRecords, readVersions, readFields, readDigestValid,
    readShareActiveAtRelease, readTeamActiveAtRelease,
    readMembersActiveAtRelease, readGrantActiveAtRelease,
    readPrincipalsActiveAtRelease, readBeforeExpiry, delivered,
    readReceiptCount, readAuditCount, denialObserved
>>

Init ==
    /\ running = TRUE
    /\ clock = 0
    /\ teamActive = TRUE
    /\ sharerMember = TRUE
    /\ recipientMember = TRUE
    /\ sharerActive = TRUE
    /\ recipientActive = TRUE
    /\ grantActive = TRUE
    /\ shareState = "prepared"
    /\ headVersion = 1
    /\ pinnedVersionAvailable = TRUE
    /\ pinnedDigestValid = TRUE
    /\ shareVersionAtCommit = NoVersion
    /\ everCommitted = FALSE
    /\ commitReceiptCount = 0
    /\ commitAuditCount = 0
    /\ shareGrantCharge = 0
    /\ readCount = 0
    /\ readRecords = [k \in Keys |-> NoRecord]
    /\ readVersions = [k \in Keys |-> NoVersion]
    /\ readFields = [k \in Keys |-> {}]
    /\ readDigestValid = [k \in Keys |-> FALSE]
    /\ readShareActiveAtRelease = [k \in Keys |-> FALSE]
    /\ readTeamActiveAtRelease = [k \in Keys |-> FALSE]
    /\ readMembersActiveAtRelease = [k \in Keys |-> FALSE]
    /\ readGrantActiveAtRelease = [k \in Keys |-> FALSE]
    /\ readPrincipalsActiveAtRelease = [k \in Keys |-> FALSE]
    /\ readBeforeExpiry = [k \in Keys |-> FALSE]
    /\ delivered = [k \in Keys |-> FALSE]
    /\ readReceiptCount = 0
    /\ readAuditCount = 0
    /\ denialObserved = FALSE

TypeOK ==
    /\ running \in BOOLEAN
    /\ clock \in 0..Expiry
    /\ teamActive \in BOOLEAN
    /\ sharerMember \in BOOLEAN
    /\ recipientMember \in BOOLEAN
    /\ sharerActive \in BOOLEAN
    /\ recipientActive \in BOOLEAN
    /\ grantActive \in BOOLEAN
    /\ shareState \in {"prepared", "committed", "revoked"}
    /\ headVersion \in {1, 2}
    /\ pinnedVersionAvailable \in BOOLEAN
    /\ pinnedDigestValid \in BOOLEAN
    /\ shareVersionAtCommit \in {NoVersion, 1}
    /\ everCommitted \in BOOLEAN
    /\ commitReceiptCount \in 0..1
    /\ commitAuditCount \in 0..1
    /\ shareGrantCharge \in 0..1
    /\ readCount \in 0..ReadLimit
    /\ readRecords \in [Keys -> {NoRecord, "version-1-public-projection"}]
    /\ readVersions \in [Keys -> {NoVersion, 1}]
    /\ readFields \in [Keys -> SUBSET Fields]
    /\ readDigestValid \in [Keys -> BOOLEAN]
    /\ readShareActiveAtRelease \in [Keys -> BOOLEAN]
    /\ readTeamActiveAtRelease \in [Keys -> BOOLEAN]
    /\ readMembersActiveAtRelease \in [Keys -> BOOLEAN]
    /\ readGrantActiveAtRelease \in [Keys -> BOOLEAN]
    /\ readPrincipalsActiveAtRelease \in [Keys -> BOOLEAN]
    /\ readBeforeExpiry \in [Keys -> BOOLEAN]
    /\ delivered \in [Keys -> BOOLEAN]
    /\ readReceiptCount \in 0..ReadLimit
    /\ readAuditCount \in 0..ReadLimit
    /\ denialObserved \in BOOLEAN

CurrentTeamAccess ==
    /\ teamActive
    /\ sharerMember
    /\ recipientMember

CommitAllowed ==
    /\ shareState = "prepared"
    /\ clock < Expiry
    /\ grantActive
    /\ sharerActive
    /\ recipientActive
    /\ CurrentTeamAccess
    /\ headVersion = 1
    /\ pinnedVersionAvailable
    /\ pinnedDigestValid

ReadAllowed ==
    /\ shareState = "committed"
    /\ clock < Expiry
    /\ grantActive
    /\ sharerActive
    /\ recipientActive
    /\ CurrentTeamAccess
    /\ pinnedVersionAvailable
    /\ pinnedDigestValid
    /\ commitReceiptCount = 1

CommitShare ==
    /\ running
    /\ shareState = "prepared"
    /\ IF CommitAllowed
          THEN
            /\ shareState' = "committed"
            /\ shareVersionAtCommit' = headVersion
            /\ everCommitted' = TRUE
            /\ commitReceiptCount' = 1
            /\ commitAuditCount' = 1
            /\ shareGrantCharge' = 1
            /\ denialObserved' = FALSE
          ELSE
            /\ shareState' = shareState
            /\ shareVersionAtCommit' = shareVersionAtCommit
            /\ everCommitted' = everCommitted
            /\ commitReceiptCount' = commitReceiptCount
            /\ commitAuditCount' = commitAuditCount
            /\ shareGrantCharge' = shareGrantCharge
            /\ denialObserved' = TRUE
    /\ UNCHANGED <<
        running, clock, teamActive, sharerMember, recipientMember,
        sharerActive, recipientActive, grantActive, headVersion,
        pinnedVersionAvailable, pinnedDigestValid, readCount, readRecords,
        readVersions, readFields, readDigestValid,
        readShareActiveAtRelease, readTeamActiveAtRelease,
        readMembersActiveAtRelease, readGrantActiveAtRelease,
        readPrincipalsActiveAtRelease, readBeforeExpiry, delivered,
        readReceiptCount, readAuditCount
        >>

Read(k) ==
    /\ k \in Keys
    /\ running
    /\ readRecords[k] = NoRecord
    /\ IF ReadAllowed /\ readCount < ReadLimit
          THEN
            /\ readRecords' = [readRecords EXCEPT ![k] = "version-1-public-projection"]
            /\ readVersions' = [readVersions EXCEPT ![k] = 1]
            /\ readFields' = [readFields EXCEPT ![k] = {PublicField}]
            /\ readDigestValid' = [readDigestValid EXCEPT ![k] = TRUE]
            /\ readShareActiveAtRelease' = [readShareActiveAtRelease EXCEPT ![k] = TRUE]
            /\ readTeamActiveAtRelease' = [readTeamActiveAtRelease EXCEPT ![k] = teamActive]
            /\ readMembersActiveAtRelease' = [readMembersActiveAtRelease EXCEPT ![k] = sharerMember /\ recipientMember]
            /\ readGrantActiveAtRelease' = [readGrantActiveAtRelease EXCEPT ![k] = grantActive]
            /\ readPrincipalsActiveAtRelease' = [readPrincipalsActiveAtRelease EXCEPT ![k] = sharerActive /\ recipientActive]
            /\ readBeforeExpiry' = [readBeforeExpiry EXCEPT ![k] = clock < Expiry]
            /\ delivered' = [delivered EXCEPT ![k] = TRUE]
            /\ readCount' = readCount + 1
            /\ readReceiptCount' = readReceiptCount + 1
            /\ readAuditCount' = readAuditCount + 1
            /\ denialObserved' = FALSE
          ELSE
            /\ readRecords' = readRecords
            /\ readVersions' = readVersions
            /\ readFields' = readFields
            /\ readDigestValid' = readDigestValid
            /\ readShareActiveAtRelease' = readShareActiveAtRelease
            /\ readTeamActiveAtRelease' = readTeamActiveAtRelease
            /\ readMembersActiveAtRelease' = readMembersActiveAtRelease
            /\ readGrantActiveAtRelease' = readGrantActiveAtRelease
            /\ readPrincipalsActiveAtRelease' = readPrincipalsActiveAtRelease
            /\ readBeforeExpiry' = readBeforeExpiry
            /\ delivered' = delivered
            /\ readCount' = readCount
            /\ readReceiptCount' = readReceiptCount
            /\ readAuditCount' = readAuditCount
            /\ denialObserved' = TRUE
    /\ UNCHANGED <<
        running, clock, teamActive, sharerMember, recipientMember,
        sharerActive, recipientActive, grantActive, shareState, headVersion,
        pinnedVersionAvailable, pinnedDigestValid, shareVersionAtCommit,
        everCommitted, commitReceiptCount, commitAuditCount, shareGrantCharge
        >>

Retry(k) ==
    /\ k \in Keys
    /\ running
    /\ readRecords[k] # NoRecord
    /\ IF ReadAllowed
          THEN
            /\ delivered' = [delivered EXCEPT ![k] = TRUE]
            /\ denialObserved' = FALSE
          ELSE
            /\ delivered' = delivered
            /\ denialObserved' = TRUE
    /\ UNCHANGED <<
        running, clock, teamActive, sharerMember, recipientMember,
        sharerActive, recipientActive, grantActive, shareState, headVersion,
        pinnedVersionAvailable, pinnedDigestValid, shareVersionAtCommit,
        everCommitted, commitReceiptCount, commitAuditCount, shareGrantCharge,
        readCount, readRecords, readVersions, readFields, readDigestValid,
        readShareActiveAtRelease, readTeamActiveAtRelease,
        readMembersActiveAtRelease, readGrantActiveAtRelease,
        readPrincipalsActiveAtRelease, readBeforeExpiry, readReceiptCount,
        readAuditCount
        >>

LoseResponse(k) ==
    /\ k \in Keys
    /\ running
    /\ readRecords[k] # NoRecord
    /\ delivered[k]
    /\ delivered' = [delivered EXCEPT ![k] = FALSE]
    /\ running' = FALSE
    /\ UNCHANGED <<
        clock, teamActive, sharerMember, recipientMember,
        sharerActive, recipientActive, grantActive, shareState, headVersion,
        pinnedVersionAvailable, pinnedDigestValid, shareVersionAtCommit,
        everCommitted, commitReceiptCount, commitAuditCount, shareGrantCharge,
        readCount, readRecords, readVersions, readFields, readDigestValid,
        readShareActiveAtRelease, readTeamActiveAtRelease,
        readMembersActiveAtRelease, readGrantActiveAtRelease,
        readPrincipalsActiveAtRelease, readBeforeExpiry, readReceiptCount,
        readAuditCount
        >>
    /\ denialObserved' = FALSE

Crash ==
    /\ running
    /\ running' = FALSE
    /\ UNCHANGED <<
        clock, teamActive, sharerMember, recipientMember,
        sharerActive, recipientActive, grantActive, shareState, headVersion,
        pinnedVersionAvailable, pinnedDigestValid, shareVersionAtCommit,
        everCommitted, commitReceiptCount, commitAuditCount, shareGrantCharge,
        readCount, readRecords, readVersions, readFields, readDigestValid,
        readShareActiveAtRelease, readTeamActiveAtRelease,
        readMembersActiveAtRelease, readGrantActiveAtRelease,
        readPrincipalsActiveAtRelease, readBeforeExpiry, delivered,
        readReceiptCount, readAuditCount
        >>
    /\ denialObserved' = FALSE

Restart ==
    /\ ~running
    /\ running' = TRUE
    /\ UNCHANGED <<
        clock, teamActive, sharerMember, recipientMember,
        sharerActive, recipientActive, grantActive, shareState, headVersion,
        pinnedVersionAvailable, pinnedDigestValid, shareVersionAtCommit,
        everCommitted, commitReceiptCount, commitAuditCount, shareGrantCharge,
        readCount, readRecords, readVersions, readFields, readDigestValid,
        readShareActiveAtRelease, readTeamActiveAtRelease,
        readMembersActiveAtRelease, readGrantActiveAtRelease,
        readPrincipalsActiveAtRelease, readBeforeExpiry, delivered,
        readReceiptCount, readAuditCount
        >>
    /\ denialObserved' = FALSE

RevokeShare ==
    /\ shareState \in {"prepared", "committed"}
    /\ shareState' = "revoked"
    /\ UNCHANGED <<
        running, clock, teamActive, sharerMember, recipientMember,
        sharerActive, recipientActive, grantActive, headVersion,
        pinnedVersionAvailable, pinnedDigestValid, shareVersionAtCommit,
        everCommitted, commitReceiptCount, commitAuditCount, shareGrantCharge,
        readCount, readRecords, readVersions, readFields, readDigestValid,
        readShareActiveAtRelease, readTeamActiveAtRelease,
        readMembersActiveAtRelease, readGrantActiveAtRelease,
        readPrincipalsActiveAtRelease, readBeforeExpiry, delivered,
        readReceiptCount, readAuditCount
        >>
    /\ denialObserved' = FALSE

RemoveSharerFromTeam ==
    /\ teamActive
    /\ sharerMember
    /\ sharerMember' = FALSE
    /\ shareState' = IF shareState \in {"prepared", "committed"} THEN "revoked" ELSE shareState
    /\ UNCHANGED <<
        running, clock, teamActive, recipientMember,
        sharerActive, recipientActive, grantActive, headVersion,
        pinnedVersionAvailable, pinnedDigestValid, shareVersionAtCommit,
        everCommitted, commitReceiptCount, commitAuditCount, shareGrantCharge,
        readCount, readRecords, readVersions, readFields, readDigestValid,
        readShareActiveAtRelease, readTeamActiveAtRelease,
        readMembersActiveAtRelease, readGrantActiveAtRelease,
        readPrincipalsActiveAtRelease, readBeforeExpiry, delivered,
        readReceiptCount, readAuditCount
        >>
    /\ denialObserved' = FALSE

RemoveRecipientFromTeam ==
    /\ teamActive
    /\ recipientMember
    /\ recipientMember' = FALSE
    /\ shareState' = IF shareState \in {"prepared", "committed"} THEN "revoked" ELSE shareState
    /\ UNCHANGED <<
        running, clock, teamActive, sharerMember,
        sharerActive, recipientActive, grantActive, headVersion,
        pinnedVersionAvailable, pinnedDigestValid, shareVersionAtCommit,
        everCommitted, commitReceiptCount, commitAuditCount, shareGrantCharge,
        readCount, readRecords, readVersions, readFields, readDigestValid,
        readShareActiveAtRelease, readTeamActiveAtRelease,
        readMembersActiveAtRelease, readGrantActiveAtRelease,
        readPrincipalsActiveAtRelease, readBeforeExpiry, delivered,
        readReceiptCount, readAuditCount
        >>
    /\ denialObserved' = FALSE

DeactivateSharer ==
    /\ sharerActive
    /\ sharerActive' = FALSE
    /\ UNCHANGED <<
        running, clock, teamActive, sharerMember, recipientMember,
        recipientActive, grantActive, shareState, headVersion,
        pinnedVersionAvailable, pinnedDigestValid, shareVersionAtCommit,
        everCommitted, commitReceiptCount, commitAuditCount, shareGrantCharge,
        readCount, readRecords, readVersions, readFields, readDigestValid,
        readShareActiveAtRelease, readTeamActiveAtRelease,
        readMembersActiveAtRelease, readGrantActiveAtRelease,
        readPrincipalsActiveAtRelease, readBeforeExpiry, delivered,
        readReceiptCount, readAuditCount
        >>
    /\ denialObserved' = FALSE

DeactivateRecipient ==
    /\ recipientActive
    /\ recipientActive' = FALSE
    /\ UNCHANGED <<
        running, clock, teamActive, sharerMember, recipientMember,
        sharerActive, grantActive, shareState, headVersion,
        pinnedVersionAvailable, pinnedDigestValid, shareVersionAtCommit,
        everCommitted, commitReceiptCount, commitAuditCount, shareGrantCharge,
        readCount, readRecords, readVersions, readFields, readDigestValid,
        readShareActiveAtRelease, readTeamActiveAtRelease,
        readMembersActiveAtRelease, readGrantActiveAtRelease,
        readPrincipalsActiveAtRelease, readBeforeExpiry, delivered,
        readReceiptCount, readAuditCount
        >>
    /\ denialObserved' = FALSE

RevokeGrant ==
    /\ grantActive
    /\ grantActive' = FALSE
    /\ UNCHANGED <<
        running, clock, teamActive, sharerMember, recipientMember,
        sharerActive, recipientActive, shareState, headVersion,
        pinnedVersionAvailable, pinnedDigestValid, shareVersionAtCommit,
        everCommitted, commitReceiptCount, commitAuditCount, shareGrantCharge,
        readCount, readRecords, readVersions, readFields, readDigestValid,
        readShareActiveAtRelease, readTeamActiveAtRelease,
        readMembersActiveAtRelease, readGrantActiveAtRelease,
        readPrincipalsActiveAtRelease, readBeforeExpiry, delivered,
        readReceiptCount, readAuditCount
        >>
    /\ denialObserved' = FALSE

PublishVersionTwo ==
    /\ headVersion = 1
    /\ headVersion' = 2
    /\ UNCHANGED <<
        running, clock, teamActive, sharerMember, recipientMember,
        sharerActive, recipientActive, grantActive, shareState,
        pinnedVersionAvailable, pinnedDigestValid, shareVersionAtCommit,
        everCommitted, commitReceiptCount, commitAuditCount, shareGrantCharge,
        readCount, readRecords, readVersions, readFields, readDigestValid,
        readShareActiveAtRelease, readTeamActiveAtRelease,
        readMembersActiveAtRelease, readGrantActiveAtRelease,
        readPrincipalsActiveAtRelease, readBeforeExpiry, delivered,
        readReceiptCount, readAuditCount
        >>
    /\ denialObserved' = FALSE

TamperPinnedVersion ==
    /\ pinnedDigestValid
    /\ pinnedDigestValid' = FALSE
    /\ UNCHANGED <<
        running, clock, teamActive, sharerMember, recipientMember,
        sharerActive, recipientActive, grantActive, shareState, headVersion,
        pinnedVersionAvailable, shareVersionAtCommit,
        everCommitted, commitReceiptCount, commitAuditCount, shareGrantCharge,
        readCount, readRecords, readVersions, readFields, readDigestValid,
        readShareActiveAtRelease, readTeamActiveAtRelease,
        readMembersActiveAtRelease, readGrantActiveAtRelease,
        readPrincipalsActiveAtRelease, readBeforeExpiry, delivered,
        readReceiptCount, readAuditCount
        >>
    /\ denialObserved' = FALSE

Expire ==
    /\ clock < Expiry
    /\ clock' = clock + 1
    /\ UNCHANGED <<
        running, teamActive, sharerMember, recipientMember,
        sharerActive, recipientActive, grantActive, shareState, headVersion,
        pinnedVersionAvailable, pinnedDigestValid, shareVersionAtCommit,
        everCommitted, commitReceiptCount, commitAuditCount, shareGrantCharge,
        readCount, readRecords, readVersions, readFields, readDigestValid,
        readShareActiveAtRelease, readTeamActiveAtRelease,
        readMembersActiveAtRelease, readGrantActiveAtRelease,
        readPrincipalsActiveAtRelease, readBeforeExpiry, delivered,
        readReceiptCount, readAuditCount
        >>
    /\ denialObserved' = FALSE

Next ==
    \/ CommitShare
    \/ \E k \in Keys: Read(k)
    \/ \E k \in Keys: Retry(k)
    \/ \E k \in Keys: LoseResponse(k)
    \/ Crash
    \/ Restart
    \/ RevokeShare
    \/ RemoveSharerFromTeam
    \/ RemoveRecipientFromTeam
    \/ DeactivateSharer
    \/ DeactivateRecipient
    \/ RevokeGrant
    \/ PublishVersionTwo
    \/ TamperPinnedVersion
    \/ Expire

Spec == Init /\ [][Next]_vars

ReadSet == {k \in Keys : readRecords[k] # NoRecord}

TypeOKInvariant == TypeOK

CommitEvidenceAtomic ==
    /\ (everCommitted =>
          /\ commitReceiptCount = 1
          /\ commitAuditCount = 1
          /\ shareGrantCharge = 1
          /\ shareVersionAtCommit = 1)
    /\ (~everCommitted =>
          /\ commitReceiptCount = 0
          /\ commitAuditCount = 0
          /\ shareGrantCharge = 0
          /\ shareVersionAtCommit = NoVersion)
    /\ (shareState = "committed" => everCommitted)

ReadQuotaConserved ==
    /\ readCount <= ReadLimit
    /\ readCount = Cardinality(ReadSet)

ReadEvidenceAtomic ==
    /\ readReceiptCount = readCount
    /\ readAuditCount = readCount

ExactVersionProjectionOnly ==
    \A k \in Keys:
        readRecords[k] # NoRecord =>
            /\ readVersions[k] = 1
            /\ readFields[k] = {PublicField}
            /\ readDigestValid[k]
            /\ readRecords[k] = "version-1-public-projection"

NoRestrictedFieldDisclosure ==
    \A k \in Keys: SecretField \notin readFields[k]

ReleaseWasAuthorized ==
    \A k \in Keys:
        readRecords[k] # NoRecord =>
            /\ readShareActiveAtRelease[k]
            /\ readTeamActiveAtRelease[k]
            /\ readMembersActiveAtRelease[k]
            /\ readGrantActiveAtRelease[k]
            /\ readPrincipalsActiveAtRelease[k]
            /\ readBeforeExpiry[k]

CommitVersionWasCurrent ==
    everCommitted => shareVersionAtCommit = 1

ProtectedEffects == <<
    shareState, shareVersionAtCommit, everCommitted,
    commitReceiptCount, commitAuditCount, shareGrantCharge,
    readCount, readRecords, readVersions, readFields, readDigestValid,
    readReceiptCount, readAuditCount
>>

DeniedAttemptHasNoEffect ==
    [] [denialObserved' =>
        ProtectedEffects' = ProtectedEffects]_vars

=============================================================================