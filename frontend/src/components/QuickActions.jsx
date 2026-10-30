import {
    useEffect,
    useRef,
    useState
} from "react";
import { useNavigate } from "react-router-dom";
import { ClipboardList, FileText, Play, PlugZap } from "lucide-react";

import api from "../services/api";

import {
    createScanJob,
    getScanJobProgress,
    setActiveScanJob,
    getActiveScanJob,
    clearActiveScanJob,
} from "../services/scanJobService.js";

import "./QuickActions.css";

import ScanProgressModal from "./ScanProgressModal";


function QuickActions({ onRefresh }) {

    const navigate = useNavigate();

    const [showScanner, setShowScanner] =
        useState(false);

    const [activeJobId, setActiveJobId] =
        useState(null);

    const [scanProgress, setScanProgress] =
        useState(null);

    const [scanError, setScanError] =
        useState(null);

    const [scanCompleted, setScanCompleted] =
        useState(false);

    const [scanStatus, setScanStatus] =
        useState("queued");

    const pollingRef =
        useRef(null);

    /*
     * Prevent the onboarding-triggered scan
     * from starting more than once.
     */
    const onboardingScanStarted =
        useRef(false);

    // =====================================
    // BROWSER REFRESH RECOVERY
    // =====================================
    useEffect(() => {
        const active = getActiveScanJob();
        if (active && active.jobId) {
            setActiveJobId(active.jobId);
            setShowScanner(true);
            pollScanJob(active.jobId);
        }
        return () => stopPolling();
    }, []);

    // =====================================
    // STOP JOB POLLING
    // =====================================

    const stopPolling = () => {

        if (pollingRef.current) {

            clearInterval(
                pollingRef.current
            );

            pollingRef.current = null;

        }

    };


    // =====================================
    // POLL SCAN JOB
    // =====================================

    const pollScanJob = (jobId) => {

        stopPolling();

        const checkJob = async () => {

            try {

                const progressData =
                    await getScanJobProgress(jobId);

                if (!progressData) {

                    return;

                }

                setScanProgress(progressData);

                const status =
                    (progressData.job_status || progressData.status || "queued").toLowerCase();

                setScanStatus(
                    status
                );

                // -------------------------
                // COMPLETED
                // -------------------------

                if (
                    status ===
                    "completed"
                ) {

                    stopPolling();
                    clearActiveScanJob();

                    setScanCompleted(
                        true
                    );

                    if (onRefresh) {

                        onRefresh();

                    }

                    return;

                }

                // -------------------------
                // FAILED
                // -------------------------

                if (
                    status ===
                    "failed"
                ) {

                    stopPolling();
                    clearActiveScanJob();

                    setScanError(
                        progressData.error_message ||
                        "AWS Security Scan Failed."
                    );

                    return;

                }

            }

            catch (err) {

                console.error(
                    "Scan Job Polling Error:",
                    err
                );

            }

        };

        /*
         * Check immediately.
         */

        checkJob();

        /*
         * Continue checking every 2 seconds.
         */

        pollingRef.current =
            setInterval(
                checkJob,
                2000
            );

    };


    // =====================================
    // START AWS SCAN JOB
    // =====================================

    const runAwsScan = async () => {

        try {

            stopPolling();


            setScanCompleted(
                false
            );


            setScanStatus(
                "queued"
            );


            const accountResponse =
                await api.get(
                    "/aws/accounts"
                );


            const accounts =
                accountResponse.data?.accounts;


            if (
                !accounts ||
                accounts.length === 0
            ) {

                alert(
                    "No AWS Account Connected."
                );

                return;

            }


            const accountId =
                accounts[0]._id;


            setShowScanner(
                true
            );


            /*
             * Create asynchronous scan job.
             */

            const response =
                await createScanJob(
                    accountId
                );


            const job =
                response?.job;


            const jobId =
                job?._id;


            if (!jobId) {

                throw new Error(
                    "Scan job ID was not returned by the server."
                );

            }

            setActiveJobId(jobId);
            setActiveScanJob(jobId, accountId);
            setScanError(null);

            setScanStatus(
                job.status ||
                "queued"
            );


            /*
             * Start polling the job.
             */

            pollScanJob(
                jobId
            );

        }

        catch (err) {

            console.error(
                "AWS Scan Job Error:",
                err
            );


            stopPolling();

            setShowScanner(
                false
            );


            alert(
                err.response?.data?.detail ||
                err.response?.data?.message ||
                err.message ||
                "AWS Scan Failed."
            );

        }

    };


    // =====================================
    // CLEANUP
    // =====================================

    useEffect(() => {

        return () => {

            stopPolling();

        };

    }, []);


    // =====================================
    // ONBOARDING FIRST-SCAN TRIGGER
    // =====================================

    useEffect(() => {

        const params =
            new URLSearchParams(
                window.location.search
            );


        const onboardingScan =
            params.get(
                "onboarding"
            );


        if (
            onboardingScan !== "scan"
        ) {

            return;

        }


        if (
            onboardingScanStarted.current
        ) {

            return;

        }


        onboardingScanStarted.current =
            true;


        /*
         * Remove the query parameter
         * immediately so refreshing the
         * dashboard does not start another scan.
         */

        window.history.replaceState(
            {},
            "",
            window.location.pathname
        );


        /*
         * Start the asynchronous scan job.
         */

        runAwsScan();

    }, []);


    // =====================================
    // =====================================
    // UI
    // =====================================

    return (

        <>

            <div className="quick-card">
                <div className="quick-grid">
                    <button type="button" className="quick-action" onClick={runAwsScan}>
                        <Play size={16} aria-hidden="true" />
                        <span>Run scan</span>
                    </button>
                    <button type="button" className="quick-action" onClick={() => navigate("/reports")}>
                        <FileText size={16} aria-hidden="true" />
                        <span>View reports</span>
                    </button>
                    <button type="button" className="quick-action" onClick={() => navigate("/settings")}>
                        <ClipboardList size={16} aria-hidden="true" />
                        <span>Manage rules</span>
                    </button>
                    <button type="button" className="quick-action" onClick={() => navigate("/connect-aws")}>
                        <PlugZap size={16} aria-hidden="true" />
                        <span>Add AWS account</span>
                    </button>
                </div>

            </div>


            <ScanProgressModal
                open={showScanner}
                jobId={activeJobId}
                progress={scanProgress}
                status={scanStatus}
                completed={scanCompleted}
                error={scanError}
                onClose={() => {
                    stopPolling();
                    setShowScanner(false);
                }}
                onComplete={() => {
                    setScanCompleted(true);
                    if (onRefresh) {
                        onRefresh();
                    }
                }}
                onRetry={() => {
                    runAwsScan();
                }}
            />

        </>

    );

}


export default QuickActions;