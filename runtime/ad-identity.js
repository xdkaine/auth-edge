'use strict';
const {createHash}=require('node:crypto');
function adSubject(config,guid){
  if(typeof guid!=='string'||!/^[a-f0-9]{32}$/.test(guid))throw new Error('Stable AD identity unavailable');
  const namespace=createHash('sha256').update(`${config.ldapDomain.toLowerCase()}\0${config.ldapSearchBase.toLowerCase()}`).digest('hex');
  return `ad-guid:v1:${namespace}:${guid}`;
}
function isAdSubject(value){return typeof value==='string'&&/^ad-guid:v1:[a-f0-9]{64}:[a-f0-9]{32}$/.test(value);}
function adGuid(config,subject){
  if(!isAdSubject(subject))throw new Error('Stable AD identity unavailable');
  const guid=subject.slice(-32);
  if(adSubject(config,guid)!==subject)throw new Error('Directory namespace changed');
  return guid;
}
module.exports={adSubject,isAdSubject,adGuid};
