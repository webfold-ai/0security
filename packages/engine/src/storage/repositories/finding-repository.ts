// FindingRepository: persistence for findings.
import { parseFindingBusinessContext, type FindingBusinessContext } from "../../shared/business-context.js";
import { ImpactAssessmentSchema, type ImpactAssessment } from "../../shared/index.js";
import { eq, desc, and, isNotNull } from "drizzle-orm";
import type { Finding, FindingTriageStatus } from "../../shared/index.js";
import * as schema from "../schema.js";
import { findingStatuses, type FindingStatusDB } from "../schema.js";
import { iterateLatestFindingMetadata, getFindingFamilyMetadata, selectFindingFamiliesBySeverity, selectFindingsBySeverity, type RankedFindingOptions } from "../finding-priority.js";
import { parseExecutedPoc, type ExecutedPoc } from "../../shared/executed-poc.js";
import { parseFindingReproduction, parseReproductionResult, type FindingReproduction } from "../../shared/reproduction.js";
import { parseFindingLiveVerification, serializeFindingLiveVerification, type FindingLiveVerification } from "../live-verification.js";
import { buildFindingFingerprint, type PersistedFindingReviewFields, type FindingModelVerification, parseFindingModelVerification, serializeFindingModelVerification, serializeFindingReproduction, serializeExecutedPoc, serializeFindingSourceVerification, serializeFindingVerificationResult, serializeFindingReviewAnnotation, restoreFindingReviewFields, deriveEvidenceFromPocSteps, normalizeWorkflowStatus, type WorkflowStatus } from "../finding-helpers.js";
import { parseStoredRootCause } from "../../shared/root-cause.js";
import type { RootCause } from "../../shared/index.js";
import { effectiveTriageStatus } from "../../shared/triage-expiry.js";
import { Repository } from "./base.js";
import { redactValue } from "../../redaction/index.js";

/** What goes with a triage decision beyond the status and note. */
export interface TriageDetails { expiresAt?: string; approver?: string }

export class FindingRepository extends Repository {

  // ── Findings ──

  saveFinding(scanId: string, finding: Finding): void {
    const workflowFinding = finding as Finding & {
      workflowStatus?: string | null;
      workflowAssignee?: string | null;
    };
    const scan = this.owner.getScan(scanId);
    const fingerprint = finding.fingerprint ?? buildFindingFingerprint(scan?.target ?? scanId, finding);
    const latestTriage = this.owner.getLatestFindingByFingerprint(fingerprint);
    // An acceptance that has lapsed is not carried onto a new scan's row: the finding is open again.
    const lapsed = latestTriage ? effectiveTriageStatus(latestTriage) !== (latestTriage.triageStatus ?? "new") : false;
    const inheritedTriage = lapsed ? undefined : latestTriage;
    const inheritedWorkflowStatus = normalizeWorkflowStatus(
      workflowFinding.workflowStatus ?? inheritedTriage?.workflowStatus,
      {
        status: finding.status,
        triageStatus: finding.triageStatus ?? inheritedTriage?.triageStatus ?? "new",
      },
    );
    const inheritedWorkflowAssignee = workflowFinding.workflowAssignee ?? inheritedTriage?.workflowAssignee ?? null;
    const impactAssessmentJson = finding.impactAssessment
      ? JSON.stringify(finding.impactAssessment)
      : null;
    const layerVerdictsJson =
      finding.layerVerdicts && finding.layerVerdicts.length > 0
        ? JSON.stringify(finding.layerVerdicts)
        : null;
    // 0#170 — persist the optional PoC step graph. NULL when the agent
    // only produced prose evidence; JSON-stringified PocStep[] otherwise. The
    // field is additive: existing readers that ignore it keep working.
    const pocStepsJson =
      finding.pocSteps && finding.pocSteps.length > 0
        ? JSON.stringify(finding.pocSteps)
        : null;
    // 0#193 — persist the optional VerificationSpec. NULL when the
    // finding has no machine-executable re-check contract. Stored as
    // JSON text; cloud's canary watcher reads it back via
    // restorePersistedFinding to re-evaluate findings on each upstream
    // HEAD refresh. Without this column the spec was silently dropped on
    // any reload path.
    const verificationSpecJson = finding.verificationSpec
      ? JSON.stringify(finding.verificationSpec)
      : null;
    // Post-process fields are emitted after agentic verification, so they must
    // survive the final save/reload cycle rather than existing only in the
    // in-memory report.
    const semanticDedupeJson = finding.semanticDedupe
      ? JSON.stringify(finding.semanticDedupe)
      : null;
    // Deterministic-replay result + scoped source reference. Both gate the
    // source-fix action (`verification_result.status === "reproduced"` plus
    // a `reviewAnnotation.path` to scope the patch), so dropping them here
    // made every reloaded finding permanently ineligible. Serialized to
    // NULL — never `"{}"` — when absent or unusable, so a reload can never
    // manufacture a truthy-but-empty verification result.
    const verificationResultJson = serializeFindingVerificationResult(finding.verification_result);
    const reviewAnnotationJson = serializeFindingReviewAnnotation(finding.reviewAnnotation);
    // A source-only summary has independent conservative parsing and never
    // populates `verification_result` or the source-fix gate.
    const sourceVerificationJson = serializeFindingSourceVerification(finding.sourceVerification);
    const candidateFindingRank = finding.findingRank;
    const findingRank =
      typeof candidateFindingRank === "number" &&
      Number.isSafeInteger(candidateFindingRank) &&
      candidateFindingRank > 0
        ? candidateFindingRank
        : null;
    // Backfill prose evidence from pocSteps for findings that only carry the
    // structured form, so legacy advisory templates / dashboards still see
    // request/response/analysis text. The structured pocSteps remain canonical.
    const derivedEvidence = deriveEvidenceFromPocSteps(finding);
    const evidenceRequest = finding.evidence.request || derivedEvidence.request;
    const evidenceResponse = finding.evidence.response || derivedEvidence.response;
    const evidenceAnalysis = finding.evidence.analysis ?? derivedEvidence.analysis ?? null;
    // Written only when the finding carries them, so a rescan that re-saves a row never erases a recorded root cause.
    const rootCause = parseStoredRootCause(finding.rootCause);
    const variantFields = {
      ...(rootCause ? { rootCause: JSON.stringify(rootCause) } : {}),
      ...(finding.variantOf ? { variantOf: finding.variantOf } : {}),
    };
    this.db
      .insert(schema.findings)
      .values(redactValue({
        id: finding.id,
        scanId,
        templateId: finding.templateId,
        title: finding.title,
        description: finding.description,
        severity: finding.severity,
        category: finding.category,
        status: finding.status,
        fingerprint,
        triageStatus: finding.triageStatus ?? inheritedTriage?.triageStatus ?? "new",
        triageNote: finding.triageNote ?? inheritedTriage?.triageNote ?? null,
        triageExpiresAt: finding.triageExpiresAt ?? inheritedTriage?.triageExpiresAt ?? null,
        triageApprover: finding.triageApprover ?? inheritedTriage?.triageApprover ?? null,
        triagedAt: finding.triageStatus || inheritedTriage?.triageStatus ? new Date().toISOString() : null,
        workflowStatus: inheritedWorkflowStatus,
        workflowAssignee: inheritedWorkflowAssignee,
        workflowUpdatedAt: new Date().toISOString(),
        confidence: finding.confidence ?? null,
        cvssVector: finding.cvssVector ?? null,
        cvssScore: finding.cvssScore ?? null,
        evidenceRequest,
        evidenceResponse,
        evidenceAnalysis,
        layerVerdicts: layerVerdictsJson,
        impactAssessment: impactAssessmentJson,
        pocSteps: pocStepsJson,
        verificationSpec: verificationSpecJson,
        semanticDedupe: semanticDedupeJson,
        findingRank,
        verificationResult: verificationResultJson,
        reviewAnnotation: reviewAnnotationJson,
        sourceVerification: sourceVerificationJson,
        tool: finding.tool ?? null,
        ...variantFields,
        timestamp: finding.timestamp,
      }))
      .onConflictDoUpdate({
        target: schema.findings.id,
        set: redactValue({
          templateId: finding.templateId,
          title: finding.title,
          description: finding.description,
          severity: finding.severity,
          category: finding.category,
          status: finding.status,
          fingerprint,
          triageStatus: finding.triageStatus ?? inheritedTriage?.triageStatus ?? "new",
          triageNote: finding.triageNote ?? inheritedTriage?.triageNote ?? null,
          triageExpiresAt: finding.triageExpiresAt ?? inheritedTriage?.triageExpiresAt ?? null,
          triageApprover: finding.triageApprover ?? inheritedTriage?.triageApprover ?? null,
          triagedAt: finding.triageStatus || inheritedTriage?.triageStatus ? new Date().toISOString() : null,
          workflowStatus: inheritedWorkflowStatus,
          workflowAssignee: inheritedWorkflowAssignee,
          workflowUpdatedAt: new Date().toISOString(),
          confidence: finding.confidence ?? null,
          cvssVector: finding.cvssVector ?? null,
          cvssScore: finding.cvssScore ?? null,
          evidenceRequest,
          evidenceResponse,
          evidenceAnalysis,
          layerVerdicts: layerVerdictsJson,
          impactAssessment: impactAssessmentJson,
          pocSteps: pocStepsJson,
          verificationSpec: verificationSpecJson,
          semanticDedupe: semanticDedupeJson,
          findingRank,
          verificationResult: verificationResultJson,
          reviewAnnotation: reviewAnnotationJson,
          sourceVerification: sourceVerificationJson,
          tool: finding.tool ?? null,
          ...variantFields,
          timestamp: finding.timestamp,
        }),
      })
      .run();
    this.repos.caseGraph.syncFindingGraph(scanId, fingerprint);
  }


  getFinding(findingId: string) {
    return this.db
      .select()
      .from(schema.findings)
      .where(eq(schema.findings.id, findingId))
      .get();
  }


  /**
   * Read path for the persisted `verification_result`, `reviewAnnotation`,
   * and `sourceVerification` fields. The first two retain their existing
   * source-fix gate semantics; a source-only check is never replay evidence.
   * Each key is omitted when absent, including for pre-migration rows.
   */
  /** Only the operator scan path writes this field; ordinary model finding saves cannot forge it. */
  setFindingBusinessContext(findingId: string, context: FindingBusinessContext | undefined): void {
    const parsed = context === undefined ? undefined : parseFindingBusinessContext(context);
    if (context !== undefined && !parsed) throw new Error("Invalid operator business context");
    this.db.update(schema.findings).set(redactValue({ businessContext: parsed ? JSON.stringify(parsed) : null })).where(eq(schema.findings.id, findingId)).run();
  }

  getFindingReviewFields(findingId: string): PersistedFindingReviewFields {
    return restoreFindingReviewFields(this.owner.getFinding(findingId));
  }


  /** The second-pass model verification of a finding, or undefined when it has none. */
  getFindingModelVerification(findingId: string): FindingModelVerification | undefined {
    return parseFindingModelVerification(this.owner.getFinding(findingId)?.modelVerification);
  }


  /** Record a verification next to the finding. Touches no other column. */
  setFindingModelVerification(findingId: string, verification: FindingModelVerification): void {
    const result = this.db.update(schema.findings)
      .set(redactValue({ modelVerification: serializeFindingModelVerification(verification) }))
      .where(eq(schema.findings.id, findingId)).run();
    if (result.changes === 0) throw new Error(`Finding ${findingId} not found`);
  }


  /** The replay recipe and live verdict of a finding (`findings verify --live`). Either part may be absent. */
  getFindingLiveVerification(findingId: string): FindingLiveVerification | undefined {
    return parseFindingLiveVerification(this.owner.getFinding(findingId)?.liveVerification);
  }


  /** Merge a recipe and/or a live verdict into the finding's live record. Touches no other column, and never the static verdict. */
  setFindingLiveVerification(findingId: string, patch: FindingLiveVerification): void {
    const next = { ...this.getFindingLiveVerification(findingId), ...patch };
    const result = this.db.update(schema.findings)
      .set(redactValue({ liveVerification: serializeFindingLiveVerification(next) }))
      .where(eq(schema.findings.id, findingId)).run();
    if (result.changes === 0) throw new Error(`Finding ${findingId} not found`);
  }


  /** The structured root cause of a finding, or undefined when it has none. */
  getFindingRootCause(findingId: string): RootCause | undefined {
    return parseStoredRootCause(this.owner.getFinding(findingId)?.rootCause);
  }


  /** Record a root cause next to the finding. Touches no other column. */
  setFindingRootCause(findingId: string, rootCause: RootCause): void {
    const usable = parseStoredRootCause(rootCause);
    if (!usable) throw new Error("Not a usable root cause.");
    const result = this.db.update(schema.findings).set(redactValue({ rootCause: JSON.stringify(usable) })).where(eq(schema.findings.id, findingId)).run();
    if (result.changes === 0) throw new Error(`Finding ${findingId} not found`);
  }


  /** The findings recorded as variants of this one, oldest first. */
  listVariantsOf(findingId: string) {
    return this.db.select().from(schema.findings).where(eq(schema.findings.variantOf, findingId)).orderBy(schema.findings.timestamp, schema.findings.id).all();
  }


  /** Every variant link in this database: the variant's id, the finding it is a variant of, and the variant's status. */
  listVariantLinks(): Array<{ id: string; variantOf: string; status: string }> {
    return this.db.select({ id: schema.findings.id, variantOf: schema.findings.variantOf, status: schema.findings.status })
      .from(schema.findings).where(isNotNull(schema.findings.variantOf)).all()
      .map(row => ({ id: row.id, variantOf: row.variantOf as string, status: row.status }));
  }


  /** The stored reproduction record (proposed proof and harness result), or undefined. */
  getFindingReproduction(findingId: string): FindingReproduction | undefined {
    return parseFindingReproduction(this.owner.getFinding(findingId)?.reproduction);
  }


  /**
   * Store a proposed proof and/or a harness result next to the finding, merged with what is there. Touches no other
   * column. A result that is not a complete harness record is refused: "reproduced" cannot be stored without one.
   */
  setFindingReproduction(findingId: string, patch: FindingReproduction): void {
    if (patch.result && !parseReproductionResult(patch.result)) throw new Error("Not a complete harness result; refusing to store it.");
    const current = this.getFindingReproduction(findingId);
    const merged = serializeFindingReproduction({ proof: patch.proof ?? current?.proof, result: patch.result ?? current?.result });
    const result = this.db.update(schema.findings).set(redactValue({ reproduction: merged })).where(eq(schema.findings.id, findingId)).run();
    if (result.changes === 0) throw new Error(`Finding ${findingId} not found`);
  }


  /** The stored executed-PoC record, or undefined. */
  getFindingExecutedPoc(findingId: string): ExecutedPoc | undefined {
    return parseExecutedPoc(this.owner.getFinding(findingId)?.executedPoc);
  }


  /** Store the executed-PoC record next to the finding. Touches no other column. A record that is not complete is refused. */
  setFindingExecutedPoc(findingId: string, record: ExecutedPoc): void {
    const serialized = serializeExecutedPoc(record);
    if (!serialized) throw new Error("Not a complete executed-PoC record; refusing to store it.");
    const result = this.db.update(schema.findings).set(redactValue({ executedPoc: serialized })).where(eq(schema.findings.id, findingId)).run();
    if (result.changes === 0) throw new Error(`Finding ${findingId} not found`);
  }


  /** Record the declared-scope label of a finding. Touches no other column. A missing finding is ignored. */
  setFindingScope(findingId: string, label: { scope: "in-scope" | "out-of-scope"; reason: string; source: string }): void {
    this.db.update(schema.findings)
      .set(redactValue({ scope: label.scope, scopeReason: label.reason, scopeSource: label.source }))
      .where(eq(schema.findings.id, findingId)).run();
  }


  getFindings(scanId: string) {
    return this.db
      .select()
      .from(schema.findings)
      .where(eq(schema.findings.scanId, scanId))
      .orderBy(schema.findings.severity, schema.findings.timestamp)
      .all();
  }


  getScanFindings(scanId: string) {
    return this.owner.getFindings(scanId);
  }


  getLatestFindingForScan(scanId: string) {
    return this.db
      .select()
      .from(schema.findings)
      .where(eq(schema.findings.scanId, scanId))
      .orderBy(desc(schema.findings.timestamp))
      .get();
  }


  /** Stable bounded keyset projection for read-only external findings APIs. */
  listFindingsApiPage(options: { limit: number; scanId?: string; severity?: string; status?: string; includeSuppressed?: boolean; repo?: string; source?: string; before?: { timestamp: number; id: string } }) {
    if (!Number.isSafeInteger(options.limit) || options.limit < 1 || options.limit > 101) throw new Error("Finding API page limit must be between 1 and 101.");
    return this.sqlite.prepare(`SELECT id, scanId, timestamp FROM findings
      WHERE (@scanId IS NULL OR scanId = @scanId) AND (@severity IS NULL OR severity = @severity)
      AND (@status IS NULL OR status = @status) AND (@repo IS NULL OR repo = @repo) AND (@source IS NULL OR source = @source) AND (@includeSuppressed = 1 OR COALESCE(triageStatus, 'new') != 'suppressed')
      AND (@beforeTimestamp IS NULL OR timestamp < @beforeTimestamp OR (timestamp = @beforeTimestamp AND id < @beforeId))
      ORDER BY timestamp DESC, id DESC LIMIT @limit`).all({ limit: options.limit, scanId: options.scanId ?? null,
      severity: options.severity ?? null, status: options.status ?? null, repo: options.repo ?? null, source: options.source ?? null, includeSuppressed: options.includeSuppressed ? 1 : 0,
      beforeTimestamp: options.before?.timestamp ?? null, beforeId: options.before?.id ?? null }) as Array<{ id: string; scanId: string; timestamp: number }>;
  }


  listFindings(opts?: {
    scanId?: string;
    severity?: string;
    category?: string;
    status?: string;
    triageStatus?: string;
    limit?: number;
  }) {
    const conditions = [];
    if (opts?.scanId) conditions.push(eq(schema.findings.scanId, opts.scanId));
    if (opts?.severity) conditions.push(eq(schema.findings.severity, opts.severity));
    if (opts?.category) conditions.push(eq(schema.findings.category, opts.category));
    if (opts?.status) conditions.push(eq(schema.findings.status, opts.status));
    if (opts?.triageStatus) conditions.push(eq(schema.findings.triageStatus, opts.triageStatus));

    const query = this.db
      .select()
      .from(schema.findings)
      .orderBy(desc(schema.findings.timestamp), desc(schema.findings.id))
      .limit(opts?.limit ?? 100);

    if (conditions.length > 0) {
      return query.where(and(...conditions)).all();
    }
    return query.all();
  }


  /** Globally rank current family assessments before the body/row limit. Historical review counts remain intact. */
  listFindingFamiliesBySeverity(opts?: RankedFindingOptions) {
    return selectFindingFamiliesBySeverity(this.sqlite, opts);
  }


  /** Bounded row-level native --all list; historical rows are independently ranked. */
  listFindingsBySeverity(opts?: RankedFindingOptions) {
    return selectFindingsBySeverity(this.sqlite, opts);
  }


  /** Uncapped paged metadata for exact cross-database latest-family merging; no evidence bodies. */
  iterateLatestFindingMetadata(opts?: Omit<RankedFindingOptions, "limit">) {
    return iterateLatestFindingMetadata(this.sqlite, opts);
  }


  getFindingFamilyMetadata(key: string, opts?: { scanId?: string }) {
    return getFindingFamilyMetadata(this.sqlite, key, opts);
  }


  /** Alias for listFindings — backward compat with core agent tools */
  queryFindings(opts?: {
    scanId?: string;
    severity?: string;
    category?: string;
    status?: string;
    triageStatus?: string;
    limit?: number;
  }) {
    return this.owner.listFindings(opts);
  }


  updateFindingStatus(findingId: string, status: string): void {
    const finding = this.owner.getFinding(findingId);
    this.db
      .update(schema.findings)
      .set({ status })
      .where(eq(schema.findings.id, findingId))
      .run();
    if (finding?.fingerprint) this.repos.caseGraph.syncFindingGraph(finding.scanId, finding.fingerprint);
  }


  /** Operator business context is metadata; never changes verification or execution authority. */
  updateFindingImpactAssessment(findingId: string, assessment: ImpactAssessment | null): boolean {
    const parsed = assessment === null ? null : ImpactAssessmentSchema.parse(assessment);
    const result = this.db.update(schema.findings)
      .set(redactValue({ impactAssessment: parsed === null ? null : JSON.stringify(parsed) }))
      .where(eq(schema.findings.id, findingId)).run();
    return result.changes > 0;
  }


  saveFindingPocExecution(findingId: string, execution: unknown): void {
    const serialized = JSON.stringify(execution);
    this.db
      .update(schema.findings)
      .set(redactValue({ pocExecution: serialized }))
      .where(eq(schema.findings.id, findingId))
      .run();
  }


  updateFindingTriageByFingerprint(
    fingerprint: string,
    triageStatus: FindingTriageStatus,
    triageNote?: string,
    details: TriageDetails = {},
  ): void {
    const latestFinding = this.owner.getLatestFindingByFingerprint(fingerprint);
    // Accept is accepted risk: it never closes the finding. Only a dismissal (false positive) cancels it.
    // Undo (back to "new") reopens a finding that a dismissal had cancelled.
    const workflowStatus = triageStatus === "suppressed"
      ? "cancelled"
      : triageStatus === "new" && latestFinding?.workflowStatus === "cancelled" ? "backlog" : null;
    this.db
      .update(schema.findings)
      .set(redactValue({
        triageStatus,
        triageNote: triageNote ?? null,
        triageExpiresAt: triageStatus === "new" ? null : details.expiresAt ?? null,
        triageApprover: triageStatus === "new" ? null : details.approver ?? null,
        triagedAt: new Date().toISOString(),
        ...(workflowStatus
          ? {
              workflowStatus,
              workflowUpdatedAt: new Date().toISOString(),
            }
          : {}),
      }))
      .where(eq(schema.findings.fingerprint, fingerprint))
      .run();
    const refreshedFinding = this.owner.getLatestFindingByFingerprint(fingerprint) ?? latestFinding;
    if (refreshedFinding) {
      this.owner.logEvent({
        scanId: refreshedFinding.scanId,
        stage: "triage",
        eventType: "triage_updated",
        findingId: refreshedFinding.id,
        payload: {
          fingerprint,
          triageStatus,
          workflowStatus: workflowStatus ?? refreshedFinding.workflowStatus ?? "backlog",
          triageNote: triageNote ?? null,
          ...(triageStatus !== "new" && details.expiresAt ? { triageExpiresAt: details.expiresAt } : {}),
          ...(triageStatus !== "new" && details.approver ? { triageApprover: details.approver } : {}),
        },
        timestamp: Date.now(),
      });
      this.repos.caseGraph.syncFindingGraph(refreshedFinding.scanId, fingerprint);
      return;
    }
    this.repos.caseGraph.syncFindingGraph("", fingerprint);
  }


  updateFindingWorkflowByFingerprint(
    fingerprint: string,
    workflowStatus: WorkflowStatus,
    workflowAssignee?: string | null,
  ): void {
    const latestFinding = this.owner.getLatestFindingByFingerprint(fingerprint);
    const normalizedWorkflowStatus = normalizeWorkflowStatus(workflowStatus);
    const triageStatus =
      normalizedWorkflowStatus === "done"
        ? "accepted"
        : normalizedWorkflowStatus === "cancelled"
          ? "suppressed"
          : "new";

    this.db
      .update(schema.findings)
      .set(redactValue({
        workflowStatus: normalizedWorkflowStatus,
        workflowAssignee: workflowAssignee ?? null,
        workflowUpdatedAt: new Date().toISOString(),
        triageStatus,
        triagedAt: triageStatus === "new" ? null : new Date().toISOString(),
        triageExpiresAt: null,
        triageApprover: null,
      }))
      .where(eq(schema.findings.fingerprint, fingerprint))
      .run();
    const refreshedFinding = this.owner.getLatestFindingByFingerprint(fingerprint) ?? latestFinding;
    if (refreshedFinding) {
      this.owner.logEvent({
        scanId: refreshedFinding.scanId,
        stage: "workflow",
        eventType: "workflow_status_changed",
        findingId: refreshedFinding.id,
        payload: {
          fingerprint,
          workflowStatus: normalizedWorkflowStatus,
          workflowAssignee: workflowAssignee ?? null,
          triageStatus,
        },
        timestamp: Date.now(),
      });
      this.repos.caseGraph.syncFindingGraph(refreshedFinding.scanId, fingerprint);
      return;
    }
    this.repos.caseGraph.syncFindingGraph("", fingerprint);
  }


  /** Keeps the reason a model rejected this one row, in its triage note. The triage state, the family and any note a person wrote are left as they are. */
  setRejectionNote(findingId: string, note: string): void {
    const row = this.owner.getFinding(findingId);
    if (!row || (row.triageStatus ?? "new") !== "new" || row.triageNote) return;
    this.db.update(schema.findings).set(redactValue({ triageNote: note })).where(eq(schema.findings.id, findingId)).run();
  }

  updateFindingTriage(findingId: string, triageStatus: FindingTriageStatus, triageNote?: string, details: TriageDetails = {}): void {
    const finding = this.owner.getFinding(findingId);
    if (!finding) throw new Error(`Finding ${findingId} not found`);
    if (!finding.fingerprint) {
      // Legacy rows can predate fingerprints: triage just that row by id.
      this.db
        .update(schema.findings)
        .set(redactValue({ triageStatus, triageNote: triageNote ?? null, triageExpiresAt: triageStatus === "new" ? null : details.expiresAt ?? null, triageApprover: triageStatus === "new" ? null : details.approver ?? null, triagedAt: new Date().toISOString() }))
        .where(eq(schema.findings.id, findingId))
        .run();
      return;
    }
    this.owner.updateFindingTriageByFingerprint(finding.fingerprint, triageStatus, triageNote, details);
  }


  getLatestFindingByFingerprint(fingerprint: string) {
    return this.db
      .select()
      .from(schema.findings)
      .where(eq(schema.findings.fingerprint, fingerprint))
      .orderBy(desc(schema.findings.timestamp), desc(schema.findings.id))
      .get();
  }


  getRelatedFindings(fingerprint: string) {
    return this.db
      .select()
      .from(schema.findings)
      .where(eq(schema.findings.fingerprint, fingerprint))
      .orderBy(desc(schema.findings.timestamp), desc(schema.findings.id))
      .all();
  }


  // ── Status Pipeline: discovered → verified → confirmed → scored → reported → fixed ──

  transitionFindingStatus(findingId: string, newStatus: FindingStatusDB): void {
    const finding = this.owner.getFinding(findingId);
    if (!finding) throw new Error(`Finding ${findingId} not found`);

    const currentIdx = findingStatuses.indexOf(finding.status as FindingStatusDB);
    const newIdx = findingStatuses.indexOf(newStatus);

    // Allow "false-positive" from any state; otherwise enforce forward-only pipeline
    if (newStatus !== "false-positive" && newIdx <= currentIdx) {
      throw new Error(
        `Cannot transition from '${finding.status}' to '${newStatus}'. ` +
        `Pipeline: ${findingStatuses.join(" → ")}`
      );
    }

    this.db
      .update(schema.findings)
      .set({ status: newStatus })
      .where(eq(schema.findings.id, findingId))
      .run();
    if (finding.fingerprint) this.repos.caseGraph.syncFindingGraph(finding.scanId, finding.fingerprint);
  }


  scoreFinding(findingId: string, score: number): void {
    const finding = this.owner.getFinding(findingId);
    if (score < 0 || score > 100) throw new Error("Score must be 0-100");
    this.db
      .update(schema.findings)
      .set({ score, status: "scored" })
      .where(eq(schema.findings.id, findingId))
      .run();
    if (finding?.fingerprint) this.repos.caseGraph.syncFindingGraph(finding.scanId, finding.fingerprint);
  }


  /** Get summary stats across all findings */
  getStats() {
    const rows = this.sqlite
      .prepare(
        `SELECT severity, COUNT(*) as count FROM findings GROUP BY severity`
      )
      .all() as { severity: string; count: number }[];
    const stats: Record<string, number> = {};
    for (const row of rows) stats[row.severity] = row.count;
    return {
      total: rows.reduce((sum, r) => sum + r.count, 0),
      critical: stats["critical"] ?? 0,
      high: stats["high"] ?? 0,
      medium: stats["medium"] ?? 0,
      low: stats["low"] ?? 0,
      info: stats["info"] ?? 0,
    };
  }
}
