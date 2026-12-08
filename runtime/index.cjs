'use strict'
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto')
const keys=require('./keys.cjs')
const {freePort,waitFor,spawnWithPrivateConfig,readRpc,stopProcess}=require('../../../src/wallet-engines/sdk/process.cjs')
const {units,format,integer}=require('../../../src/wallet-engines/sdk/planner.cjs')
const ASSET='0'.repeat(64)
const STARTUP_TIMEOUT_MS=10*60_000
const safeNumber=n=>{const value=Number(n);if(!Number.isSafeInteger(value)||value<0)throw new Error('Unsafe Xelis atomic amount');return value}
const history=(address,rows,height)=>{
  const deltas=[],transactions=[]
  for(const row of rows){
    let delta=0n,from='',to='',fee=0n
    if(row.coinbase)delta=integer(row.coinbase.reward)
    else if(row.incoming){delta=row.incoming.transfers.filter(t=>t.asset===ASSET).reduce((n,t)=>n+integer(t.amount),0n);from=row.incoming.from;to=address}
    else if(row.outgoing){fee=integer(row.outgoing.fee);delta=-row.outgoing.transfers.filter(t=>t.asset===ASSET).reduce((n,t)=>n+integer(t.amount),fee);from=address;to=row.outgoing.transfers.find(t=>t.asset===ASSET)?.destination||''}
    else continue
    const timestamp=Math.floor(row.timestamp/1000),confirmations=Math.max(0,height-row.topoheight+1)
    deltas.push({txid:row.hash,satoshis:delta.toString(),height:row.topoheight,timestamp})
    transactions.push({txid:row.hash,time:timestamp,confirmations,fee:format(fee,8),vin:from?[{address:from,value:format(delta<0n?-delta:delta,8)}]:[{coinbase:'reward'}],vout:to?[{n:0,value:format(delta<0n?-delta-fee:delta,8),scriptPubKey:{address:to}}]:[{n:0,value:format(delta,8),scriptPubKey:{address}}]})
  }
  return{ok:true,address,txids:deltas.map(d=>d.txid),deltas,transactions,mempool:[]}
}
const createRuntime=context=>{
  let active=null,generation=0
  const current=address=>{if(!active||active.address!==address)throw new Error('Unlock this Xelis wallet before checking its balance');if(active.error)throw new Error(active.error);return active}
  const rpc=(state,method,params)=>context.rpc?context.rpc(state,method,params):readRpc(state.url,method,params,state.auth)
  const derive=async({mnemonic})=>{
    const derived=keys.derive(mnemonic)
    if(active?.address===derived.address){derived.key.fill(0);return{address:derived.address}}
    const revision=++generation
    await stopActive()
    if(revision!==generation)throw new Error('Wallet was locked during restoration')
    const state={address:derived.address,ready:false,generation:revision,child:null};active=state
    state.starting=(async()=>{
      const dir=path.join(context.baseDir,crypto.createHash('sha256').update(state.address).digest('hex'))
      const tables=path.join(context.baseDir,'tables');await fs.promises.mkdir(tables,{recursive:true,mode:0o700})
      const port=await freePort(),password=crypto.randomBytes(32).toString('hex')
      const config={rpc:{bind_address:`127.0.0.1:${port}`,username:'altbase',password,threads:1,notify_events_concurrency:1},network_handler:{daemon_address:context.nodeUrl,offline_mode:false},precomputed_tables:{precomputed_tables_l1:23,precomputed_tables_path:tables+path.sep},log:{log_level:'off',file_log_level:null,disable_file_logging:true,disable_file_log_date_based:true,auto_compress_logs:false,disable_log_color:true,disable_interactive_mode:true,filename_log:'wallet.log',logs_path:dir+path.sep,logs_modules:[],disable_ascii_art:true,datetime_format:'[%Y-%m-%d] (%H:%M:%S%.3f)'},wallet_path:path.join(dir,'data'),password:derived.password,seed:derived.nativeMnemonic,n_decryption_threads:1,network_concurrency:1,network:'mainnet',enable_xswd:false,history_scan_mode:'all',force_stable_balance:true}
      if(active!==state)return
      state.child=await (context.spawnWithPrivateConfig||spawnWithPrivateConfig)(context.binary,config,dir)
      if(active!==state){await stopProcess(state.child);throw new Error('Wallet locked')}
      state.url=`http://127.0.0.1:${port}/json_rpc`;state.auth='Basic '+Buffer.from('altbase:'+password).toString('base64')
      // The wallet builds its decryption table before opening the local RPC port.
      const address=await waitFor(()=>rpc(state,'get_address',{}),state.child,STARTUP_TIMEOUT_MS)
      if((typeof address==='string'?address:address.address)!==state.address)throw new Error('Xelis local wallet address does not match the restored key')
      state.ready=true
    })().catch(async()=>{
      await stopProcess(state.child)
      if(active===state)state.error='Local Xelis wallet failed to start; reopen the wallet to retry'
    }).finally(()=>{derived.key.fill(0);derived.password='';derived.nativeMnemonic=''})
    return{address:state.address}
  }
  const snapshot=async({address,network,includeHistory=true,historyLimit=50,historyOffset=0})=>{
    const state=current(address)
    if(!state.ready)return{syncing:true,height:0,targetHeight:network?.blocks||0}
    const [online,height]=await Promise.all([rpc(state,'is_online'),rpc(state,'get_topoheight').catch(error=>{if(error.rpcCode===-32004)return 0;throw error})])
    if(!online)throw new Error('Xelis remote node connection is unavailable')
    const target=network?.stableTopoheight??network?.blocks
    if(!Number.isSafeInteger(target)||target<1)throw new Error('Current Xelis node height is unavailable')
    if(!Number.isSafeInteger(height)||height<target)return{syncing:true,height,targetHeight:target}
    const balance=integer(await rpc(state,'get_balance',{})).toString()
    return{syncing:false,height,targetHeight:target,balance:{balance,balance_spendable:balance,received:balance,immature:'0'},history:includeHistory?history(address,await rpc(state,'list_transactions',{asset:ASSET,limit:Math.min(200,historyLimit),skip:historyOffset}),height):undefined}
  }
  const plan=async params=>{
    if(!keys.validate(params.toAddress))throw new Error('Enter a standard mainnet Xelis address')
    const state=current(params.fromAddress),network=await context.getNetwork(),snap=await snapshot({address:params.fromAddress,network,includeHistory:false})
    if(snap.syncing)throw new Error('Wait for the Xelis wallet to finish synchronizing')
    const balance=integer(snap.balance.balance_spendable),requested=params.sendMax?balance:units(params.amountCoin,8)
    let fee=integer(await rpc(state,'estimate_fees',{transfers:[{amount:safeNumber(requested),asset:ASSET,destination:params.toAddress}]}))
    if(params.feeCoin){const custom=units(params.feeCoin,8);if(custom<fee)throw new Error('Fee changed; review the current fee');fee=custom}
    const amount=params.sendMax?balance-fee:requested
    if(amount<=0n||amount+fee>balance)throw new Error('Insufficient synchronized Xelis balance')
    if(params.maxFeeCoin&&fee>units(params.maxFeeCoin,8))throw new Error('Fee changed; review the current fee')
    return{amountCoin:format(amount,8),feeCoin:format(fee,8),feeSatoshis:safeNumber(fee)}
  }
  const prepare=async params=>{
    const approved=await plan(params)
    if(params.sendMax&&params.amountCoin&&units(params.amountCoin,8)!==units(approved.amountCoin,8))throw new Error('MAX changed; review the current amount')
    const state=current(params.fromAddress)
    const tx=await rpc(state,'build_transaction',{transfers:[{amount:safeNumber(units(approved.amountCoin,8)),asset:ASSET,destination:params.toAddress}],fee:{fixed:approved.feeSatoshis},fee_limit:approved.feeSatoshis,broadcast:false,tx_as_hex:true})
    if(!tx.tx_as_hex||!tx.hash||integer(tx.fee)!==BigInt(approved.feeSatoshis))throw new Error('Xelis transaction does not match the approved fee')
    if(!/^[0-9a-f]{64}$/i.test(tx.hash))throw new Error('Xelis wallet returned an invalid transaction hash')
    state.prepared={txid:tx.hash,hex:tx.tx_as_hex,approved,at:Date.now()}
    return{txid:tx.hash,...approved}
  }
  const broadcastPrepared=async({txid})=>{
    const state=active,prepared=state?.prepared
    if(!state?.ready||!prepared||prepared.txid!==txid||Date.now()-prepared.at>120000){
      const error=new Error('Prepared Xelis transaction expired, was already attempted, or the wallet was locked')
      error.txid=txid;error.uncertain=!(state?.ready&&prepared?.txid===txid);throw error
    }
    // Consume before awaiting the relay. A timeout cannot trigger a replay.
    state.prepared=null
    try{
      const result=await (context.submitTransaction||((hex)=>readRpc(context.nodeUrl+'/json_rpc','submit_transaction',{data:hex})))(prepared.hex)
      if(result!==true)throw new Error('Xelis node did not acknowledge the transaction; check its hash before retrying')
      return{txid:prepared.txid,...prepared.approved}
    }catch(error){
      const failure=new Error(error instanceof Error?error.message:'Xelis submission response unavailable')
      failure.txid=prepared.txid
      const status=Number(error?.status)
      failure.uncertain=!(status>=400&&status<500&&status!==408)
      throw failure
    }finally{prepared.hex=''}
  }
  // Compatibility for callers predating the durable renderer checkpoint.
  const send=async params=>broadcastPrepared(await prepare(params))
  const stopActive=async()=>{const previous=active;active=null;if(previous){await stopProcess(previous.child);await previous.starting;await stopProcess(previous.child);previous.auth=''}}
  const close=async()=>{++generation;await stopActive()}
  return{derive,validate:async({address})=>({valid:keys.validate(address)}),snapshot,status:params=>snapshot({...params,address:active?.address,includeHistory:false}),plan,prepare,broadcastPrepared,send,export:async({mnemonic})=>{const d=keys.derive(mnemonic);try{return{secret:d.nativeMnemonic}}finally{d.key.fill(0)}},close}
}
module.exports={createRuntime,history}
