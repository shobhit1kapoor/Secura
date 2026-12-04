-------------------- MODULE SecuraPayment --------------------
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    OpA,
    OpB,
    Amount,
    TenantLimit,
    RootLimit,
    LeafLimit,
    Expiry,
    InitialCash

Ops == {OpA, OpB}

ASSUME
    /\ OpA # OpB
    /\ Amount > 0
    /\ Amount + Amount > TenantLimit
    /\ LeafLimit = Amount
    /\ RootLimit = Amount + Amount
    /\ Expiry > 0
    /\ InitialCash >= Amount + Amount

VARIABLES
    status,
    running,
    clock,
    rootActive,
    leafActive,
    approverActive,
    invoiceVersion,
    vendorVersion,
    preparedInvoiceVersion,
    preparedVendorVersion,
    digestValid,
    approvedDigestValid,
    invoicePaid,
    tenantSpent,
    rootSpent,
    rootDelegated,
    leafSpent,
    effectCount,
    journalRows,
    receiptCount,
    commitAuditCount,
    debitTotal,
    creditTotal,
    cashBalance,
    payableBalance,
    delivered,
    activeAtCommit,
    approvalAtCommit,
    digestAtCommit,
    invoiceVersionAtCommit,
    vendorVersionAtCommit

vars == <<
    status,
    running,
    clock,
    rootActive,
    leafActive,
    approverActive,
    invoiceVersion,
    vendorVersion,
    preparedInvoiceVersion,
    preparedVendorVersion,
    digestValid,
    approvedDigestValid,
    invoicePaid,
    tenantSpent,
    rootSpent,
    rootDelegated,
    leafSpent,
    effectCount,
    journalRows,
    receiptCount,
    commitAuditCount,
    debitTotal,
    creditTotal,
    cashBalance,
    payableBalance,
    delivered,
    activeAtCommit,
    approvalAtCommit,
    digestAtCommit,
    invoiceVersionAtCommit,
    vendorVersionAtCommit
>>

Init ==
    /\ status = [o \in Ops |-> "prepared"]
    /\ running = TRUE
    /\ clock = 0
    /\ rootActive = TRUE
    /\ leafActive = [o \in Ops |-> TRUE]
    /\ approverActive = TRUE
    /\ invoiceVersion = [o \in Ops |-> 1]
    /\ vendorVersion = [o \in Ops |-> 1]
    /\ preparedInvoiceVersion = [o \in Ops |-> 1]
    /\ preparedVendorVersion = [o \in Ops |-> 1]
    /\ digestValid = [o \in Ops |-> TRUE]
    /\ approvedDigestValid = [o \in Ops |-> FALSE]
    /\ invoicePaid = [o \in Ops |-> FALSE]
    /\ tenantSpent = 0
    /\ rootSpent = 0
    /\ rootDelegated = RootLimit
    /\ leafSpent = [o \in Ops |-> 0]
    /\ effectCount = [o \in Ops |-> 0]
    /\ journalRows = [o \in Ops |-> 0]
    /\ receiptCount = [o \in Ops |-> 0]
    /\ commitAuditCount = [o \in Ops |-> 0]
    /\ debitTotal = 0
    /\ creditTotal = 0
    /\ cashBalance = InitialCash
    /\ payableBalance = InitialCash
    /\ delivered = [o \in Ops |-> FALSE]
    /\ activeAtCommit = [o \in Ops |-> FALSE]
    /\ approvalAtCommit = [o \in Ops |-> FALSE]
    /\ digestAtCommit = [o \in Ops |-> FALSE]
    /\ invoiceVersionAtCommit = [o \in Ops |-> 0]
    /\ vendorVersionAtCommit = [o \in Ops |-> 0]

TypeOK ==
    /\ status \in [Ops -> {"prepared", "authorized", "committed", "denied"}]
    /\ running \in BOOLEAN
    /\ clock \in 0..Expiry
    /\ rootActive \in BOOLEAN
    /\ leafActive \in [Ops -> BOOLEAN]
    /\ approverActive \in BOOLEAN
    /\ invoiceVersion \in [Ops -> {1, 2}]
    /\ vendorVersion \in [Ops -> {1, 2}]
    /\ preparedInvoiceVersion \in [Ops -> {1}]
    /\ preparedVendorVersion \in [Ops -> {1}]
    /\ digestValid \in [Ops -> BOOLEAN]
    /\ approvedDigestValid \in [Ops -> BOOLEAN]
    /\ invoicePaid \in [Ops -> BOOLEAN]
    /\ tenantSpent \in 0..(2 * Amount)
    /\ rootSpent \in 0..RootLimit
    /\ rootDelegated \in 0..RootLimit
    /\ leafSpent \in [Ops -> 0..LeafLimit]
    /\ effectCount \in [Ops -> 0..1]
    /\ journalRows \in [Ops -> 0..1]
    /\ receiptCount \in [Ops -> 0..1]
    /\ commitAuditCount \in [Ops -> 0..1]
    /\ debitTotal \in 0..(2 * Amount)
    /\ creditTotal \in 0..(2 * Amount)
    /\ cashBalance \in 0..InitialCash
    /\ payableBalance \in 0..InitialCash
    /\ delivered \in [Ops -> BOOLEAN]
    /\ activeAtCommit \in [Ops -> BOOLEAN]
    /\ approvalAtCommit \in [Ops -> BOOLEAN]
    /\ digestAtCommit \in [Ops -> BOOLEAN]
    /\ invoiceVersionAtCommit \in [Ops -> 0..2]
    /\ vendorVersionAtCommit \in [Ops -> 0..2]

Approve(o) ==
    /\ running
    /\ status[o] = "prepared"
    /\ approverActive
    /\ status' = [status EXCEPT ![o] = "authorized"]
    /\ approvedDigestValid' = [approvedDigestValid EXCEPT ![o] = digestValid[o]]
    /\ UNCHANGED <<
        running, clock, rootActive, leafActive, approverActive,
        invoiceVersion, vendorVersion, preparedInvoiceVersion,
        preparedVendorVersion, digestValid, invoicePaid,
        tenantSpent, rootSpent, rootDelegated, leafSpent,
        effectCount, journalRows, receiptCount, commitAuditCount,
        debitTotal, creditTotal, cashBalance, payableBalance, delivered,
        activeAtCommit, approvalAtCommit, digestAtCommit,
        invoiceVersionAtCommit, vendorVersionAtCommit
        >>

EditInvoice(o) ==
    /\ running
    /\ ~invoicePaid[o]
    /\ invoiceVersion[o] = 1
    /\ invoiceVersion' = [invoiceVersion EXCEPT ![o] = 2]
    /\ UNCHANGED <<
        status, running, clock, rootActive, leafActive, approverActive,
        vendorVersion, preparedInvoiceVersion, preparedVendorVersion,
        digestValid, approvedDigestValid, invoicePaid,
        tenantSpent, rootSpent, rootDelegated, leafSpent,
        effectCount, journalRows, receiptCount, commitAuditCount,
        debitTotal, creditTotal, cashBalance, payableBalance, delivered,
        activeAtCommit, approvalAtCommit, digestAtCommit,
        invoiceVersionAtCommit, vendorVersionAtCommit
        >>

EditVendor(o) ==
    /\ running
    /\ ~invoicePaid[o]
    /\ vendorVersion[o] = 1
    /\ vendorVersion' = [vendorVersion EXCEPT ![o] = 2]
    /\ UNCHANGED <<
        status, running, clock, rootActive, leafActive, approverActive,
        invoiceVersion, preparedInvoiceVersion, preparedVendorVersion,
        digestValid, approvedDigestValid, invoicePaid,
        tenantSpent, rootSpent, rootDelegated, leafSpent,
        effectCount, journalRows, receiptCount, commitAuditCount,
        debitTotal, creditTotal, cashBalance, payableBalance, delivered,
        activeAtCommit, approvalAtCommit, digestAtCommit,
        invoiceVersionAtCommit, vendorVersionAtCommit
        >>

TamperOperation(o) ==
    /\ running
    /\ status[o] \in {"prepared", "authorized"}
    /\ digestValid[o]
    /\ digestValid' = [digestValid EXCEPT ![o] = FALSE]
    /\ UNCHANGED <<
        status, running, clock, rootActive, leafActive, approverActive,
        invoiceVersion, vendorVersion, preparedInvoiceVersion,
        preparedVendorVersion, approvedDigestValid, invoicePaid,
        tenantSpent, rootSpent, rootDelegated, leafSpent,
        effectCount, journalRows, receiptCount, commitAuditCount,
        debitTotal, creditTotal, cashBalance, payableBalance, delivered,
        activeAtCommit, approvalAtCommit, digestAtCommit,
        invoiceVersionAtCommit, vendorVersionAtCommit
        >>

RevokeRoot ==
    /\ running
    /\ rootActive
    /\ rootActive' = FALSE
    /\ UNCHANGED <<
        status, running, clock, leafActive, approverActive,
        invoiceVersion, vendorVersion, preparedInvoiceVersion,
        preparedVendorVersion, digestValid, approvedDigestValid,
        invoicePaid, tenantSpent, rootSpent, rootDelegated, leafSpent,
        effectCount, journalRows, receiptCount, commitAuditCount,
        debitTotal, creditTotal, cashBalance, payableBalance, delivered,
        activeAtCommit, approvalAtCommit, digestAtCommit,
        invoiceVersionAtCommit, vendorVersionAtCommit
        >>

RevokeLeaf(o) ==
    /\ running
    /\ leafActive[o]
    /\ leafActive' = [leafActive EXCEPT ![o] = FALSE]
    /\ UNCHANGED <<
        status, running, clock, rootActive, approverActive,
        invoiceVersion, vendorVersion, preparedInvoiceVersion,
        preparedVendorVersion, digestValid, approvedDigestValid,
        invoicePaid, tenantSpent, rootSpent, rootDelegated, leafSpent,
        effectCount, journalRows, receiptCount, commitAuditCount,
        debitTotal, creditTotal, cashBalance, payableBalance, delivered,
        activeAtCommit, approvalAtCommit, digestAtCommit,
        invoiceVersionAtCommit, vendorVersionAtCommit
        >>

DeactivateApprover ==
    /\ running
    /\ approverActive
    /\ approverActive' = FALSE
    /\ UNCHANGED <<
        status, running, clock, rootActive, leafActive,
        invoiceVersion, vendorVersion, preparedInvoiceVersion,
        preparedVendorVersion, digestValid, approvedDigestValid,
        invoicePaid, tenantSpent, rootSpent, rootDelegated, leafSpent,
        effectCount, journalRows, receiptCount, commitAuditCount,
        debitTotal, creditTotal, cashBalance, payableBalance, delivered,
        activeAtCommit, approvalAtCommit, digestAtCommit,
        invoiceVersionAtCommit, vendorVersionAtCommit
        >>

AdvanceClock ==
    /\ running
    /\ clock < Expiry
    /\ clock' = clock + 1
    /\ UNCHANGED <<
        status, running, rootActive, leafActive, approverActive,
        invoiceVersion, vendorVersion, preparedInvoiceVersion,
        preparedVendorVersion, digestValid, approvedDigestValid,
        invoicePaid, tenantSpent, rootSpent, rootDelegated, leafSpent,
        effectCount, journalRows, receiptCount, commitAuditCount,
        debitTotal, creditTotal, cashBalance, payableBalance, delivered,
        activeAtCommit, approvalAtCommit, digestAtCommit,
        invoiceVersionAtCommit, vendorVersionAtCommit
        >>

CommitAllowed(o) ==
    /\ rootActive
    /\ leafActive[o]
    /\ approverActive
    /\ clock < Expiry
    /\ digestValid[o]
    /\ approvedDigestValid[o]
    /\ invoiceVersion[o] = preparedInvoiceVersion[o]
    /\ vendorVersion[o] = preparedVendorVersion[o]
    /\ ~invoicePaid[o]
    /\ tenantSpent + Amount <= TenantLimit
    /\ rootSpent + Amount <= RootLimit
    /\ rootDelegated >= Amount
    /\ leafSpent[o] + Amount <= LeafLimit
    /\ cashBalance >= Amount
    /\ payableBalance >= Amount

Commit(o) ==
    /\ running
    /\ status[o] = "authorized"
    /\ IF CommitAllowed(o)
       THEN
           /\ status' = [status EXCEPT ![o] = "committed"]
           /\ invoicePaid' = [invoicePaid EXCEPT ![o] = TRUE]
           /\ invoiceVersion' = [invoiceVersion EXCEPT ![o] = @ + 1]
           /\ tenantSpent' = tenantSpent + Amount
           /\ rootSpent' = rootSpent + Amount
           /\ rootDelegated' = rootDelegated - Amount
           /\ leafSpent' = [leafSpent EXCEPT ![o] = @ + Amount]
           /\ effectCount' = [effectCount EXCEPT ![o] = 1]
           /\ journalRows' = [journalRows EXCEPT ![o] = 1]
           /\ receiptCount' = [receiptCount EXCEPT ![o] = 1]
           /\ commitAuditCount' = [commitAuditCount EXCEPT ![o] = 1]
           /\ debitTotal' = debitTotal + Amount
           /\ creditTotal' = creditTotal + Amount
           /\ cashBalance' = cashBalance - Amount
           /\ payableBalance' = payableBalance - Amount
           /\ activeAtCommit' = [activeAtCommit EXCEPT ![o] = rootActive /\ leafActive[o]]
           /\ approvalAtCommit' = [approvalAtCommit EXCEPT ![o] = approverActive]
           /\ digestAtCommit' = [digestAtCommit EXCEPT ![o] = digestValid[o] /\ approvedDigestValid[o]]
           /\ invoiceVersionAtCommit' = [invoiceVersionAtCommit EXCEPT ![o] = invoiceVersion[o]]
           /\ vendorVersionAtCommit' = [vendorVersionAtCommit EXCEPT ![o] = vendorVersion[o]]
           /\ UNCHANGED <<
               running, clock, rootActive, leafActive, approverActive,
               vendorVersion, preparedInvoiceVersion, preparedVendorVersion,
               digestValid, approvedDigestValid, delivered
               >>
       ELSE
           /\ status' = [status EXCEPT ![o] = "denied"]
           /\ UNCHANGED <<
               running, clock, rootActive, leafActive, approverActive,
               invoiceVersion, vendorVersion, preparedInvoiceVersion,
               preparedVendorVersion, digestValid, approvedDigestValid,
               invoicePaid, tenantSpent, rootSpent, rootDelegated, leafSpent,
               effectCount, journalRows, receiptCount, commitAuditCount,
               debitTotal, creditTotal, cashBalance, payableBalance, delivered,
               activeAtCommit, approvalAtCommit, digestAtCommit,
               invoiceVersionAtCommit, vendorVersionAtCommit
               >>

Crash ==
    /\ running
    /\ running' = FALSE
    /\ UNCHANGED <<
        status, clock, rootActive, leafActive, approverActive,
        invoiceVersion, vendorVersion, preparedInvoiceVersion,
        preparedVendorVersion, digestValid, approvedDigestValid,
        invoicePaid, tenantSpent, rootSpent, rootDelegated, leafSpent,
        effectCount, journalRows, receiptCount, commitAuditCount,
        debitTotal, creditTotal, cashBalance, payableBalance, delivered,
        activeAtCommit, approvalAtCommit, digestAtCommit,
        invoiceVersionAtCommit, vendorVersionAtCommit
        >>

Restart ==
    /\ ~running
    /\ running' = TRUE
    /\ UNCHANGED <<
        status, clock, rootActive, leafActive, approverActive,
        invoiceVersion, vendorVersion, preparedInvoiceVersion,
        preparedVendorVersion, digestValid, approvedDigestValid,
        invoicePaid, tenantSpent, rootSpent, rootDelegated, leafSpent,
        effectCount, journalRows, receiptCount, commitAuditCount,
        debitTotal, creditTotal, cashBalance, payableBalance, delivered,
        activeAtCommit, approvalAtCommit, digestAtCommit,
        invoiceVersionAtCommit, vendorVersionAtCommit
        >>

Retry(o) ==
    /\ running
    /\ status[o] \in {"committed", "denied"}
    /\ ~delivered[o]
    /\ delivered' = [delivered EXCEPT ![o] = TRUE]
    /\ UNCHANGED <<
        status, running, clock, rootActive, leafActive, approverActive,
        invoiceVersion, vendorVersion, preparedInvoiceVersion,
        preparedVendorVersion, digestValid, approvedDigestValid,
        invoicePaid, tenantSpent, rootSpent, rootDelegated, leafSpent,
        effectCount, journalRows, receiptCount, commitAuditCount,
        debitTotal, creditTotal, cashBalance, payableBalance,
        activeAtCommit, approvalAtCommit, digestAtCommit,
        invoiceVersionAtCommit, vendorVersionAtCommit
        >>

Next ==
    \/ \E o \in Ops: Approve(o)
    \/ \E o \in Ops: EditInvoice(o)
    \/ \E o \in Ops: EditVendor(o)
    \/ \E o \in Ops: TamperOperation(o)
    \/ RevokeRoot
    \/ \E o \in Ops: RevokeLeaf(o)
    \/ DeactivateApprover
    \/ AdvanceClock
    \/ \E o \in Ops: Commit(o)
    \/ Crash
    \/ Restart
    \/ \E o \in Ops: Retry(o)

Spec == Init /\ [][Next]_vars

BudgetConservation ==
    /\ tenantSpent <= TenantLimit
    /\ rootSpent + rootDelegated = RootLimit
    /\ rootSpent = leafSpent[OpA] + leafSpent[OpB]
    /\ tenantSpent = rootSpent

AtMostOneSharedBudgetCommit ==
    Cardinality({o \in Ops: status[o] = "committed"}) <= 1

ExactCommitAdmission ==
    \A o \in Ops:
        status[o] = "committed"
        =>
            /\ activeAtCommit[o]
            /\ approvalAtCommit[o]
            /\ digestAtCommit[o]
            /\ invoiceVersionAtCommit[o] = preparedInvoiceVersion[o]
            /\ vendorVersionAtCommit[o] = preparedVendorVersion[o]

AtomicDurableOutcome ==
    \A o \in Ops:
        /\ effectCount[o] = journalRows[o]
        /\ effectCount[o] = receiptCount[o]
        /\ effectCount[o] = commitAuditCount[o]
        /\ effectCount[o] = (IF status[o] = "committed" THEN 1 ELSE 0)

BalancedLedger ==
    /\ debitTotal = creditTotal
    /\ cashBalance = InitialCash - debitTotal
    /\ payableBalance = InitialCash - creditTotal

DeniedHasNoEffect ==
    \A o \in Ops:
        status[o] = "denied"
        =>
            /\ effectCount[o] = 0
            /\ journalRows[o] = 0
            /\ receiptCount[o] = 0
            /\ commitAuditCount[o] = 0
            /\ ~invoicePaid[o]

RetryDoesNotRepeatEffect ==
    \A o \in Ops:
        delivered[o]
        => status[o] \in {"committed", "denied"}

=============================================================================
