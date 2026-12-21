import {ConnectClient} from './connect.mjs'
const client=new ConnectClient({origin:process.env.NV_ORIGIN,server:process.env.NV_SERVER,token:process.env.NV_TOKEN})
console.log(await client.capabilities())
console.log(await client.health())
console.log(await client.events(0,20))
