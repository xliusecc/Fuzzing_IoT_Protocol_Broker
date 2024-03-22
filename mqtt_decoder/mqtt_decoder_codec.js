// const mqtt = require('mqtt-packet');
// const {MqttDecoder} = require('mqtt-codec/es6/MqttDecoder');
//
// const decoder = new MqttDecoder();
// decoder.version = 5;
// // decoder.push(packets[name]);
// // const parser = decoder.parse();
//
// // const opts = { protocolVersion: 5 }; // default is 4. Usually, opts is a connect packet
// // const parser = mqtt.parser(opts);
//
// // Read input from stdin
// let input = '';
//
// process.stdin.setEncoding('utf-8');
// process.stdin.on('data', (chunk) => {
//     input += chunk;
// });
//
// process.stdin.on('end', () => {
//     // Convert the hex string to a Buffer
//     const hexBuffer = Buffer.from(input.trim(), 'hex');
//
//     // Synchronously emit the parsed packets
//     decoder.on('packet', packet => {
//         // Convert Buffer fields to strings
//         if (packet.will.payload) {
//             packet.will.payload = packet.will.payload.toString();
//         }
//
//         if (packet.properties.authenticationData){
//             packet.properties.authenticationData = packet.properties.authenticationData.toString();
//         }
//
//         if (packet.password) {
//             packet.password = packet.password.toString();
//         }
//         // console.log(packet);
//         console.log(JSON.stringify(packet));
//     });
//
//     // Parse the hexBuffer
//     decoder.push(hexBuffer);
//     const parser = decoder.parse();
//     // const bytesRead = parser.parse(hexBuffer);
//
//     // console.log(`Bytes left in the parser: ${hexBuffer.length - bytesRead}`);
// });
//
const { MqttDecoder } = require('mqtt-codec');

// Read input from stdin
let input = '';

process.stdin.setEncoding('utf-8');
process.stdin.on('data', (chunk) => {
    input += chunk;
});

process.stdin.on('end', () => {
    // Convert the hex string to a Buffer
    const hexBuffer = Buffer.from(input.trim(), 'hex');

    // Initialize MQTT decoder
    const decoder = new MqttDecoder();
    decoder.version = 4;
    // Parse the hexBuffer
    decoder.push(hexBuffer);
    let packet;
    while (packet = decoder.parse()) {

        if (packet.d) {
            packet.d = packet.d.toString();
        }

        // if (packet.properties.authenticationData){
        //     packet.properties.authenticationData = packet.properties.authenticationData.toString();
        // }
        //
        // if (packet.password) {
        //     packet.password = packet.password.toString();
        // }

        console.log(JSON.stringify(packet));
    }
});