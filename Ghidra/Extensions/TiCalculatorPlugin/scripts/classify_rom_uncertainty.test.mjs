import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import {classify, listingDiscovery} from './classify_rom_uncertainty.mjs';
import {compareReports} from './compare_rom_accesses.mjs';

test('comparison distinguishes coverage gains, losses and denominator changes', () => {
  const entry = (pcodeOpIndex, reached) => ({pcodeOpIndex,kind:'READ',role:'MEMORY',size:1,
    operandIndex:reached?1:-1,
    resolution:reached?'UNIQUE':'UNKNOWN',reason:reached?'NONE':'UNREACHED'});
  const before = {hash:{sha256:'hash',model:'TI-81',accesses:{'ram:0000':[
    entry(0,false),entry(1,true),entry(2,false)]}}};
  const after = {hash:{sha256:'hash',model:'TI-81',accesses:{'ram:0000':[
    entry(0,true),entry(1,false),entry(3,false)]}}};
  assert.deepEqual(compareReports(before,after).coverage,
    {matched:2,gained:1,lost:1,newlyReported:1,noLongerReported:1});
  assert.throws(()=>compareReports(before,{}),/different ROM hashes/);
});

test('comparison reports changed unique physical destinations and logical pointers', () => {
  const reference = (byteOffset, logicalAddress, addressText) =>
    ({byteOffset,logicalAddress,addressText});
  const beforeAccess = {pcodeOpIndex:0,kind:'READ',role:'MEMORY',size:2,
    resolution:'UNIQUE',reason:'NONE',logicalAddresses:[0x7fff],destinations:[
      reference(0,0x7fff,'WIN1_ROM_03::7fff'),reference(1,0x8000,'WIN2_ROM_00::8000')]};
  const report = access => ({hash:{sha256:'hash',model:'TI-86',accesses:{'ram:0000':[access]}}});
  const before = report(beforeAccess);
  const changedBank = {...beforeAccess,destinations:[
    reference(0,0x7fff,'WIN1_ROM_04::7fff'),beforeAccess.destinations[1]]};
  const comparison = compareReports(before,report(changedBank));
  assert.deepEqual(comparison.destinationChanges,{logical:0,physical:1,uniquePhysical:1});
  assert.deepEqual(comparison.destinationExamples.uniquePhysical[0].after,changedBank.destinations);
  assert.deepEqual(comparison.transitions,{'UNIQUE->UNIQUE':1});
  assert.deepEqual(compareReports(before,report({...beforeAccess,logicalAddresses:[0x8000]}))
    .destinationChanges,{logical:1,physical:0,uniquePhysical:0});
  assert.deepEqual(compareReports(before,report({...beforeAccess,destinations:[
    beforeAccess.destinations[1],...beforeAccess.destinations]})).destinationChanges,
  {logical:0,physical:0,uniquePhysical:0});
});

test('listing discovery separates service roots and handles cycles and missing targets', () => {
  const result = listingDiscovery({model:'TI-83', instructionsDetail:{
    'ram:0000':{flows:['ram:0100']},
    'ram:0100':{fallThrough:'ram:0100'},
    'ram:0008':{flows:['ram:0200','ram:ffff']},
    'ram:0200':{}, 'ram:0300':{}}});
  assert.deepEqual([...result.hardware].sort(),['ram:0000','ram:0100']);
  assert.equal(result.services.has('ram:0200'),true);
  assert.equal(result.services.has('ram:0300'),false);
});

test('analyzed physical aliases remain explicitly unvisited in the public denominator', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ti-audit-alias-'));
  try {
    const reports = path.join(root,'reports');
    fs.mkdirSync(reports);
    const bytes = Buffer.alloc(0x8000);
    fs.writeFileSync(path.join(root,'fixture.bin'),bytes);
    const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
    const access = {pcodeOpIndex:0,kind:'READ',role:'MEMORY',size:1,
      resolution:'UNKNOWN',reason:'UNREACHED',logicalAddresses:[],expressions:[],destinations:[]};
    fs.writeFileSync(path.join(reports,sha256+'.json'),JSON.stringify({sha256,model:'TI-81',
      accesses:{'ram:0200':[access], 'WIN1_ROM_00::4200':[{...access,
        resolution:'RELATIONAL',reason:'SYMBOLIC_POINTER',expressions:['$runtime.HL']}]},
      instructionsDetail:{'ram:0008':{flows:['ram:0200']},
        'ram:0200':{text:'LD A,(HL)'}, 'WIN1_ROM_00::4200':{text:'LD A,(HL)'}}}));
    const result = classify(reports,root,
      new URL('../src/main/java/com/codyps/ghidra/ticalc/TiCalculatorModel.java',import.meta.url));
    assert.equal(result.counts.UNKNOWN,1);
    assert.equal(result.counts['unreached/analyzed-physical-alias'],1);
    assert.equal(result.counts['unreached/discovery/other/service-listing-path'],1);
  } finally {
    fs.rmSync(root,{recursive:true});
  }
});

test('audit distinguishes padding candidates, unvisited code and independent confidence', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ti-audit-test-'));
  try {
    const reports = path.join(root, 'reports');
    fs.mkdirSync(reports);
    const bytes = Buffer.alloc(0x10000, 0);
    bytes.fill(255, 0x100, 0x120);
    fs.writeFileSync(path.join(root, 'fixture.bin'), bytes);
    const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
    const unknown = {pcodeOpIndex:0,kind:'READ',role:'MEMORY',size:1,
      resolution:'UNKNOWN',reason:'UNREACHED',logicalAddresses:[],expressions:[],destinations:[]};
    const report = {sha256,model:'TI-81',auditSchemaVersion:1,
      flowFrontiers:{'ram:0300':'SUMMARIZED_COPIED_BOOT:fff8->4104;UNKNOWN_RETURN_ADDRESS'},
      auditCounts:{'UNREACHED/pointer/NOT_EVALUATED':2, 'UNREACHED/mapper/NOT_EVALUATED':2},
      audit:{'ram:0100':[{coverage:'UNREACHED',pointer:'NOT_EVALUATED',mapper:'NOT_EVALUATED'}],
        'ram:0200':[{coverage:'UNREACHED',pointer:'NOT_EVALUATED',mapper:'NOT_EVALUATED'}]},
      accesses:{'ram:0100':[unknown], 'ram:0200':[unknown]},
      instructionsDetail:{'ram:0100':{text:'RST 38h',function:''},
        'ram:0200':{text:'LD A,(HL)',function:'ram:0200'}}};
    const file = path.join(reports, sha256+'.json');
    fs.writeFileSync(file, JSON.stringify(report));
    const model = new URL('../src/main/java/com/codyps/ghidra/ticalc/TiCalculatorModel.java', import.meta.url);
    const result = classify(reports,root,model);
    assert.equal(result.images,1);
    assert.equal(result.frontiers.UNKNOWN_RETURN_ADDRESS,1);
    assert.equal(result.frontiers.SUMMARIZED_COPIED_BOOT,undefined);
    assert.equal(result.summarizedTransfers.SUMMARIZED_COPIED_BOOT,1);
    assert.equal(result.counts.UNKNOWN,2);
    assert.equal(result.counts['unreached/ff-run-16+'],1);
    assert.equal(result.counts['unreached/non-ff/unvisited-function'],1);
    assert.equal(result.confidence['UNREACHED/pointer/NOT_EVALUATED'],2);
    report.auditCounts['UNREACHED/pointer/NOT_EVALUATED']=1;
    fs.writeFileSync(file,JSON.stringify(report));
    assert.throws(()=>classify(reports,root,model),/Audit count mismatch/);
    report.auditCounts['UNREACHED/pointer/NOT_EVALUATED']=2;
    report.sha256='missing';
    fs.writeFileSync(file,JSON.stringify(report));
    assert.throws(()=>classify(reports,root,model),/ROM hash not found/);
    report.sha256=sha256;
    report.auditSchemaVersion=99;
    fs.writeFileSync(file,JSON.stringify(report));
    assert.throws(()=>classify(reports,root,model),/Unsupported audit schema/);
  } finally {
    fs.rmSync(root,{recursive:true});
  }
});
