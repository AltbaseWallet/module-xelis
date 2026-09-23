import { defineCoinModule } from '../../../src/coin-modules/types'
export default defineCoinModule({
  id: 'xelis', name: 'Xelis', ticker: 'XEL', networkId: 'xelis-mainnet',
  supportsMemo: false, satsPerCoin: 100000000, walletEngine: 'xelis-local',
}, 'xelis-sdk')
