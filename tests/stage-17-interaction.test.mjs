import { test } from 'node:test'
import assert from 'node:assert/strict'
import { pageWindow, mergeConsole } from '../apps/panel-web/src/interaction-model.ts'
test('dense lists expose bounded pages and clamp stale page selections without discarding records',()=>{
 const rows=Array.from({length:2048},(_,id)=>({id}));const first=pageWindow(rows,0),last=pageWindow(rows,999)
 assert.equal(first.rows.length,50);assert.equal(last.count,41);assert.equal(last.rows.at(-1).id,2047);assert.equal(last.total,2048)
 assert.equal(pageWindow(rows.slice(0,5),40).page,0);assert.equal(pageWindow([],4).rows.length,0)
 assert.deepEqual(Array.from({length:first.count},(_,i)=>pageWindow(rows,i).rows).flat(),rows)
})
test('console tail stays bounded, deduplicates cursors and resets on generation gap',()=>{
 const lines=Array.from({length:1000},(_,i)=>({cursor:i+1,text:'fixture'}))
 const first=mergeConsole(undefined,{cursor:500,gap:false,lines:lines.slice(0,500)})
 const next=mergeConsole({cursor:500,lines:first},{cursor:1000,gap:false,lines:lines.slice(450)})
 assert.equal(first.length,300);assert.equal(next.length,300);assert.equal(next[0].cursor,701)
 assert.equal(new Set(next.map(x=>x.cursor)).size,300)
 assert.deepEqual(mergeConsole({cursor:1000,lines:next},{cursor:1,gap:true,lines:lines.slice(0,1)}),lines.slice(0,1))
})
import {observationState,observationIdentity,currentReview} from '../apps/panel-web/src/interaction-model.ts'
test('topology reports observed freshness only and never marks future or missing observations live',()=>{
 assert.equal(observationState(85,100),'fresh');assert.equal(observationState(84,100),'stale');assert.equal(observationState(101,100),'unknown');assert.equal(observationState(0,100),'unknown');assert.equal(observationState(NaN,100),'unknown')
})
test('member identity fences generation and boot changes and review revision rejects stale confirmation',()=>{
 const a={node:'fixture',membershipGeneration:1,snapshot:{epoch:'a',generation:3,boot:'b'}}
 assert.notEqual(observationIdentity(a),observationIdentity({...a,membershipGeneration:2}));assert.notEqual(observationIdentity(a),observationIdentity({...a,snapshot:{...a.snapshot,boot:'c'}}));assert.notEqual(observationIdentity(a),observationIdentity({...a,snapshot:{...a.snapshot,generation:4}}));assert.equal(currentReview({revision:2},2),true);assert.equal(currentReview({revision:2},3),false);assert.equal(currentReview({revision:2},undefined),false)
})
