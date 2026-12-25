// SPDX-License-Identifier: BUSL-1.1
import {defineConfig} from '@playwright/test';
// scripts/conformance_console.py --browser names another engine here.
const browserName=process.env.CRATECTL_CONSOLE_BROWSER??'chromium';
// Firefox and WebKit take up to twice as long on GitHub's amd64 machines.
export default defineConfig({testDir:'./tests',timeout:browserName==='chromium'?180000:420000,workers:1,fullyParallel:false,retries:0,reporter:[['list'],['json']],outputDir:'../.cache/console-playwright-output',use:{browserName,...(browserName==='chromium'?{channel:'chromium'}:{}),headless:true,viewport:{width:1440,height:1000},trace:'off',video:'off',screenshot:'off',ignoreHTTPSErrors:false}});
