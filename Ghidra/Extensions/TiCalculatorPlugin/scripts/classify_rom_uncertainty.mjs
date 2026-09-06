// Read-only audit of generated analysis reports and locally supplied ROM images.
// Usage: node classify_rom_uncertainty.mjs REPORT_DIR ROM_DIR MODEL_JAVA
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {pathToFileURL} from 'node:url';

// Deliberately a listing graph, not an execution proof: bank transitions can
// redirect these edges to overlays. Keep this distinct from public coverage.
export function listingDiscovery(report) {
  const walk = roots => {
    const seen = new Set(), work = [...roots];
    for (let n = 0; n < work.length; n++) {
      const address = work[n], instruction = report.instructionsDetail?.[address];
      if (!instruction || seen.has(address)) continue;
      seen.add(address);
      work.push(...(instruction.flows ?? []));
      if (instruction.fallThrough) work.push(instruction.fallThrough);
    }
    return seen;
  };
  const reset = report.model.includes('Plus') ? 'ram:8000' : 'ram:0000';
  return {hardware:walk([reset,'ram:0038']), services:walk([reset,
    ...[0,8,16,24,32,40,48,56].map(n=>'ram:'+n.toString(16).padStart(4,'0'))])};
}

export function classify(reportsDir, romDir, modelSource) {
if (!modelSource) throw new Error('Expected report directory, ROM directory, and TiCalculatorModel.java');
function* walk(root) {
  for (const item of fs.readdirSync(root, {withFileTypes:true})) {
    const file = path.join(root, item.name);
    if (item.isDirectory()) yield* walk(file);
    else if (item.isFile() && /\.bin$/i.test(item.name)) yield file;
  }
}
const roms = new Map();
for (const file of walk(romDir)) {
  const bytes = fs.readFileSync(file);
  const hash = crypto.createHash('sha256').update(bytes).digest('hex');
  const runs = new Uint32Array(bytes.length);
  for (let i = 0; i < bytes.length;) {
    if (bytes[i] !== 255) { i++; continue; }
    let j = i + 1;
    while (j < bytes.length && bytes[j] === 255) j++;
    runs.fill(j - i, i, j);
    i = j;
  }
  roms.set(hash, {file:path.basename(file), bytes, runs});
}
const resetMaps = new Map();
const source = fs.readFileSync(modelSource, 'utf8');
for (const m of source.matchAll(/TI\w+\("([^"]+)"[^\n]*new Page\[\] \{([\s\S]*?)\}/g)) {
  resetMaps.set(m[1], [...m[2].matchAll(/(rom|ram)\((0x[0-9a-f]+|\d+)\)/g)]
    .map(p => ({kind:p[1].toUpperCase(), page:Number(p[2])})));
}
function physical(model, address) {
  const logical = parseInt(address.slice(address.lastIndexOf(':') + 1), 16);
  const space = address.slice(0, address.indexOf(':'));
  const overlay = /^WIN[123]_(ROM|RAM)_([0-9A-F]+)$/i.exec(space);
  const page = overlay ? {kind:overlay[1], page:parseInt(overlay[2],16)} :
    space === 'ram' ? resetMaps.get(model)?.[logical >>> 14] : null;
  if (!page) return null;
  const offset = model === 'TI-81' && page.kind === 'RAM' ? logical & 0x1fff : logical & 0x3fff;
  return {...page, offset, fileOffset:page.page * 0x4000 + offset};
}
const counts = {}, byModel = {}, examples = {}, physicalClasses = new Map();
function count(name, model, example, physicalKey) {
  counts[name] = (counts[name] ?? 0) + 1;
  const row = byModel[model] ??= {};
  row[name] = (row[name] ?? 0) + 1;
  const list = examples[name] ??= [];
  if (list.length < 6) list.push(example);
  if (physicalKey) (physicalClasses.get(name) ?? physicalClasses.set(name,new Set()).get(name)).add(physicalKey);
}
let images = 0;
const ambiguous = [];
const unknownOpcodes = {};
const confidence = {};
const frontiers = {};
const summarizedTransfers = {};
const execution = {};
for (const file of fs.readdirSync(reportsDir).filter(f=>f.endsWith('.json')).sort()) {
  const report = JSON.parse(fs.readFileSync(path.join(reportsDir,file),'utf8'));
  const rom = roms.get(report.sha256);
  if (!rom) throw new Error('ROM hash not found: '+report.sha256);
  if (!resetMaps.has(report.model)) throw new Error('Unknown reset map: '+report.model);
  if (report.auditSchemaVersion !== undefined && report.auditSchemaVersion !== 1) {
    throw new Error('Unsupported audit schema: '+report.auditSchemaVersion);
  }
  if (report.auditSchemaVersion === 1) {
    const measured = {};
    for (const [address, accesses] of Object.entries(report.accesses)) {
      const audits = report.audit?.[address];
      if (!audits || audits.length !== accesses.length) throw new Error('Incomplete audit at '+address);
      for (const audit of audits) {
        for (const dimension of ['pointer','mapper']) {
          const key = `${audit.coverage}/${dimension}/${audit[dimension]}`;
          measured[key] = (measured[key] ?? 0) + 1;
        }
      }
    }
    for (const key of new Set([...Object.keys(measured),...Object.keys(report.auditCounts ?? {})])) {
      if (measured[key] !== report.auditCounts?.[key]) throw new Error('Audit count mismatch: '+key);
    }
  }
  for (const [key, value] of Object.entries(report.auditCounts ?? {})) {
    confidence[key] = (confidence[key] ?? 0) + value;
  }
  execution[report.sha256] = {rom:rom.file, rounds:report.refinementRounds,
    backwardRecoveryBudgetExhaustions:report.backwardRecoveryBudgetExhaustions ?? 0,
    mapperSummaryBudgetExhaustions:report.mapperSummaryBudgetExhaustions ?? 0,
    diagnostics:report.executionDiagnostics, elapsedMillis:report.elapsedMillis};
  for (const reasons of Object.values(report.flowFrontiers ?? {})) {
    for (const reason of reasons.split(';')) {
      const kind = reason.split(':')[0];
      const counts = kind.startsWith('SUMMARIZED_') ? summarizedTransfers : frontiers;
      counts[kind] = (counts[kind] ?? 0) + 1;
    }
  }
  images++;
  const discovery = listingDiscovery(report);
  const visitedPhysical = new Set();
  const accessKey = (address, access) => {
    const p = physical(report.model,address);
    return p ? `${p.kind}:${p.page}:${p.offset}:${access.pcodeOpIndex}:${access.kind}` : null;
  };
  for (const [address, accesses] of Object.entries(report.accesses)) {
    for (const access of accesses) {
      if (access.reason !== 'UNREACHED') {
        const key = accessKey(address,access);
        if (key) visitedPhysical.add(key);
      }
    }
  }
  const functionCoverage = new Map();
  for (const [address, accesses] of Object.entries(report.accesses)) {
    const entry = report.instructionsDetail?.[address]?.function;
    if (!entry) continue;
    const coverage = functionCoverage.get(entry) ?? {visited:0,unvisited:0};
    for (const access of accesses) coverage[access.reason === 'UNREACHED' ? 'unvisited' : 'visited']++;
    functionCoverage.set(entry, coverage);
  }
  for (const [address, accesses] of Object.entries(report.accesses)) {
    const p = physical(report.model,address);
    const opcode = p?.kind === 'ROM' ? rom.bytes[p.fileOffset] : null;
    const ffRun = p?.kind === 'ROM' ? rom.runs[p.fileOffset] : 0;
    const detail = report.instructionsDetail?.[address];
    for (const access of accesses) {
      const ex = {rom:rom.file,address,text:detail?.text,role:access.role,reason:access.reason,
        logical:access.logicalAddresses.map(v=>v.toString(16)),expressions:access.expressions.slice(0,5),
        destinations:access.destinations.length,ffRun};
      const physicalKey = p ? `${report.sha256}:${p.kind}:${p.page}:${p.offset}:${access.pcodeOpIndex}:${access.kind}` : null;
      count(access.resolution,report.model,ex,physicalKey);
      count(`${access.resolution}/${access.reason}/${access.role}`,report.model,ex,physicalKey);
      if (access.reason === 'UNREACHED') {
        if (report.instructionsDetail) {
          const origin = discovery.hardware.has(address) ? 'hardware-listing-path' :
            discovery.services.has(address) ? 'service-listing-path' : 'disconnected';
          const bytesClass = opcode === 255 && ffRun >= 16 ? 'padding-candidate' : 'other';
          count(`unreached/discovery/${bytesClass}/${origin}`,report.model,ex,physicalKey);
          if (visitedPhysical.has(accessKey(address,access))) {
            count('unreached/analyzed-physical-alias',report.model,ex,physicalKey);
          }
        }
        const cl = opcode === null ? 'unreached/unknown-code-bytes' :
          opcode === 255 && ffRun >= 16 ? 'unreached/ff-run-16+' :
          opcode === 255 ? 'unreached/isolated-ff' : 'unreached/non-ff';
        count(cl,report.model,ex,physicalKey);
        if (detail && opcode !== null && opcode !== 255) {
          const coverage = !detail.function ? 'no-function' :
            functionCoverage.get(detail.function)?.visited ? 'mixed-function' : 'unvisited-function';
          count('unreached/non-ff/'+coverage,report.model,{...ex,function:detail.function},physicalKey);
        }
        const op = detail?.text?.split(' ')[0] ?? (opcode === null ? '?' : opcode.toString(16).padStart(2,'0'));
        unknownOpcodes[op] = (unknownOpcodes[op] ?? 0) + 1;
      }
      if (access.resolution === 'RELATIONAL') {
        const expression = access.expressions.join(' ');
        for (const marker of ['entry','saved','dynamic','runtime','func']) {
          if (expression.includes('$'+marker)) count('relational/tag/'+marker,report.model,ex);
        }
        for (const register of ['SP','IY','IX','HL','DE','BC']) {
          if (new RegExp('\\.'+register+'(?:[^A-Z]|$)').test(expression)) count('relational/register/'+register,report.model,ex);
        }
        if (access.expressions.some(e=>e.startsWith('bank[')) && access.expressions.some(e=>e.startsWith('memory['))) {
          count('relational/both-pointer-and-bank',report.model,ex);
        }
      }
      if (access.resolution === 'AMBIGUOUS') {
        const candidates = new Map();
        for (const d of access.destinations) {
          const q = physical(report.model,d.addressText);
          (candidates.get(d.byteOffset) ?? candidates.set(d.byteOffset,new Set()).get(d.byteOffset))
            .add(q ? `${q.kind}:${q.page}:${q.offset}` : d.addressText);
        }
        const aliasOnly = candidates.size === access.size && [...candidates.values()].every(s=>s.size===1);
        count('ambiguous/'+(aliasOnly?'alias-only':'distinct-physical'),report.model,ex);
        ambiguous.push({...ex, candidateCounts:[...candidates.values()].map(s=>s.size), mapper:detail?.mapper});
      }
    }
  }
}
if (!images) throw new Error('No analysis reports found');
return {schemaVersion:1, images,counts,confidence,frontiers,summarizedTransfers,execution,
  physicalUnique:Object.fromEntries([...physicalClasses].map(([k,s])=>[k,s.size])),
  byModel,unknownOpcodes,examples,ambiguous};
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  console.log(JSON.stringify(classify(...process.argv.slice(2)),null,2));
}
