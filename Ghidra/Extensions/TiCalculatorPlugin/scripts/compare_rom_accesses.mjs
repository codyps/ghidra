// Compare complete, hash-matched audit sets without treating denominator growth
// or deleted disassembly as an improvement in rooted access coverage.
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';

function logicalAddresses(access) {
  return [...new Set(access.logicalAddresses ?? [])].sort((a,b)=>a-b);
}

function physicalDestinations(access) {
  const destinations = new Map();
  for (const {byteOffset,logicalAddress,addressText} of access.destinations ?? []) {
    const destination = {byteOffset,logicalAddress,addressText};
    destinations.set(JSON.stringify(destination),destination);
  }
  return [...destinations.keys()].sort().map(key=>destinations.get(key));
}

export function compareReports(before, after) {
  if (JSON.stringify(Object.keys(before).sort()) !== JSON.stringify(Object.keys(after).sort())) {
    throw new Error('Report sets contain different ROM hashes');
  }
  const coverage = {matched:0, gained:0, lost:0, newlyReported:0, noLongerReported:0};
  const destinationChanges = {logical:0,physical:0,uniquePhysical:0};
  const destinationExamples = {logical:[],physical:[],uniquePhysical:[]};
  const transitions = {}, examples = {}, totals = {before:{},after:{}};
  const accesses = report => {
    const result = new Map(), occurrences = new Map();
    for (const [address,records] of Object.entries(report.accesses)) {
      for (const access of records) {
        // Operand attribution is recovered by analysis: an unvisited access uses
        // MNEMONIC (-1), while the same visited p-code access may name an operand.
        const identity = [address,access.pcodeOpIndex,access.kind,access.role,access.size];
        const key = JSON.stringify(identity), ordinal = occurrences.get(key) ?? 0;
        occurrences.set(key,ordinal + 1);
        result.set(JSON.stringify([...identity,ordinal]),access);
      }
    }
    return result;
  };
  for (const hash of Object.keys(before).sort()) {
    const left = before[hash], right = after[hash];
    if (left.sha256 !== hash || right.sha256 !== hash || left.model !== right.model) {
      throw new Error('Inconsistent report identity: '+hash);
    }
    for (const [name,report] of [['before',left],['after',right]]) {
      for (const field of ['instructions','functions','errors','elapsedMillis']) {
        totals[name][field] = (totals[name][field] ?? 0) + (report[field] ?? 0);
      }
    }
    const old = accesses(left), current = accesses(right);
    for (const key of new Set([...old.keys(),...current.keys()])) {
      const a = old.get(key), b = current.get(key);
      if (!a) { coverage.newlyReported++; continue; }
      if (!b) { coverage.noLongerReported++; continue; }
      coverage.matched++;
      if (a.reason === 'UNREACHED' && b.reason !== 'UNREACHED') coverage.gained++;
      if (a.reason !== 'UNREACHED' && b.reason === 'UNREACHED') coverage.lost++;
      const transition = a.resolution+'->'+b.resolution;
      transitions[transition] = (transitions[transition] ?? 0) + 1;
      if (a.resolution !== b.resolution || a.reason !== b.reason) {
        const list = examples[transition] ??= [];
        if (list.length < 8) list.push({sha256:hash,access:JSON.parse(key),
          before:{resolution:a.resolution,reason:a.reason},after:{resolution:b.resolution,reason:b.reason}});
      }
      const recordChange = (field, previous, next) => {
        destinationChanges[field]++;
        const list = destinationExamples[field];
        if (list.length < 8) list.push({sha256:hash,access:JSON.parse(key),before:previous,after:next});
      };
      const beforeLogical = logicalAddresses(a), afterLogical = logicalAddresses(b);
      if (JSON.stringify(beforeLogical) !== JSON.stringify(afterLogical)) {
        recordChange('logical',beforeLogical,afterLogical);
      }
      const beforePhysical = physicalDestinations(a), afterPhysical = physicalDestinations(b);
      if (JSON.stringify(beforePhysical) !== JSON.stringify(afterPhysical)) {
        recordChange('physical',beforePhysical,afterPhysical);
        if (a.resolution === 'UNIQUE' && b.resolution === 'UNIQUE') {
          recordChange('uniquePhysical',beforePhysical,afterPhysical);
        }
      }
    }
  }
  return {schemaVersion:2,images:Object.keys(before).length,coverage,transitions,totals,examples,
    destinationChanges,destinationExamples};
}

function readReports(directory) {
  const reports = {};
  for (const file of fs.readdirSync(directory).filter(name=>name.endsWith('.json'))) {
    const report = JSON.parse(fs.readFileSync(path.join(directory,file),'utf8'));
    if (!report.sha256 || reports[report.sha256]) throw new Error('Missing or duplicate ROM identity: '+file);
    reports[report.sha256] = report;
  }
  if (!Object.keys(reports).length) throw new Error('No reports in '+directory);
  return reports;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  if (process.argv.length !== 4) throw new Error('Usage: compare_rom_accesses.mjs BASELINE_DIR UPDATED_DIR');
  console.log(JSON.stringify(compareReports(readReports(process.argv[2]),readReports(process.argv[3])),null,2));
}
