'use strict'
const crypto=require('node:crypto')
const {sha3_512}=require('@noble/hashes/sha3')
const {mnemonicToSeedSync,validateMnemonic}=require('@scure/bip39')
const {wordlist}=require('@scure/bip39/wordlists/english')
const {RistrettoPoint}=require('@noble/curves/ed25519')
const {bech32}=require('@scure/base')
const words=require('./english.json')
const ORDER=2n**252n+27742317777372353535851937790883648493n
const fromLE=bytes=>BigInt('0x'+Buffer.from(bytes).reverse().toString('hex'))
const toLE=value=>Buffer.from(value.toString(16).padStart(64,'0'),'hex').reverse()
const inverse=value=>{let a=value,b=ORDER,x=1n,y=0n;while(b){const q=a/b;[a,b]=[b,a%b];[x,y]=[y,x-q*y]}return(x%ORDER+ORDER)%ORDER}
const H=RistrettoPoint.hashToCurve(sha3_512(RistrettoPoint.BASE.toRawBytes()))
const crc32=bytes=>{let c=0xffffffff;for(const byte of bytes){c^=byte;for(let i=0;i<8;i++)c=(c>>>1)^((c&1)?0xedb88320:0)}return(c^0xffffffff)>>>0}
const nativeWords=key=>{
  const result=[]
  for(let i=0;i<32;i+=4){const value=key.readUInt32LE(i),a=value%1626,b=(Math.floor(value/1626)+a)%1626,c=(Math.floor(value/1626/1626)+b)%1626;result.push(words[a],words[b],words[c])}
  result.push(result[crc32(Buffer.from(result.map(w=>w.slice(0,3)).join('')))%24]);return result.join(' ')
}
const derive=mnemonic=>{
  if(!validateMnemonic(mnemonic,wordlist))throw new Error('Invalid recovery phrase')
  const seed=Buffer.from(mnemonicToSeedSync(mnemonic))
  const material=Buffer.from(crypto.hkdfSync('sha256',seed,Buffer.from('Altbase Wallet'),'xelis/private-key/v1',64))
  try{
    const scalar=fromLE(material)%(ORDER-1n)+1n,key=toLE(scalar)
    const publicKey=Buffer.from(H.multiply(inverse(scalar)).toRawBytes())
    const address=bech32.encode('xel',bech32.toWords(Buffer.concat([publicKey,Buffer.from([0])])),2048).replace('xel1','xel:')
    return{key,address,nativeMnemonic:nativeWords(key),password:Buffer.from(crypto.hkdfSync('sha256',seed,Buffer.from('Altbase Wallet'),'xelis/storage-password/v1',32)).toString('hex')}
  }finally{seed.fill(0);material.fill(0)}
}
const validate=address=>{
  try{
    if(typeof address!=='string'||!address.startsWith('xel:')||address.length>2048)return false
    const {prefix,words}=bech32.decode(address.replace('xel:','xel1'),2048),bytes=bech32.fromWords(words)
    if(prefix!=='xel'||bytes.length!==33||bytes[32]!==0)return false
    RistrettoPoint.fromHex(bytes.slice(0,32));return true
  }catch{return false}
}
module.exports={derive,validate,nativeWords}
