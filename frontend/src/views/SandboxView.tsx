import React, { useEffect } from 'react';
import { useParams, useSearchParams } from 'react-router-dom';
import { AnalystCockpit } from '../deck/AnalystCockpit';
import { useTelemetryContext } from '../context/TelemetryContext';

export const SandboxView: React.FC = () => {
  const { sessionId: pathSessionId } = useParams<{ sessionId?: string }>();
  const [searchParams] = useSearchParams();
  const querySessionId = searchParams.get('session');
  const targetSessionId = pathSessionId || querySessionId;

  const { session, rehydrateSession } = useTelemetryContext();

  useEffect(() => {
    if (!targetSessionId || targetSessionId === 'standby' || targetSessionId === session.id) {
      return;
    }

    let isMounted = true;
    fetch(`/api/v1/vault/${targetSessionId}`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!isMounted || !data) return;
        rehydrateSession(data);
      })
      .catch(() => {});

    return () => {
      isMounted = false;
    };
  }, [targetSessionId, session.id, rehydrateSession]);

  return <AnalystCockpit />;
};
