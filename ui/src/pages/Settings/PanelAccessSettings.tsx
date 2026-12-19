import { useEffect, useState } from "react";
import Alert from "react-bootstrap/Alert";
import * as api from "src/api/backend/base";
import { useCertificates } from "src/hooks";

type AccessConfig = {
	mode: "http" | "https" | "mixed";
	httpBind: string;
	httpPort: number;
	httpsBind: string;
	httpsPort: number;
	host: string;
	certificateId: number;
};
type AccessStatus = AccessConfig & { warning?: string; certificateSource: string; recovery: boolean };

export default function PanelAccessSettings() {
	const [config, setConfig] = useState<AccessConfig | null>(null);
	const [status, setStatus] = useState<AccessStatus | null>(null);
	const [error, setError] = useState("");
	const [saved, setSaved] = useState(false);
	const [saving, setSaving] = useState(false);
	const { data: certificates = [] } = useCertificates();
	useEffect(() => {
		let active = true;
		api.get({ url: "/caddy/panel-access" })
			.then((data: AccessStatus) => {
				if (!active) return;
				setStatus(data);
				const { mode, httpBind, httpPort, httpsBind, httpsPort, host, certificateId } = data;
				setConfig({ mode, httpBind, httpPort, httpsBind, httpsPort, host, certificateId });
			})
			.catch((e: Error) => {
				if (active) setError(e.message);
			});
		return () => {
			active = false;
		};
	}, []);
	const update = (key: keyof AccessConfig, value: string | number) => {
		setConfig((old) => (old ? { ...old, [key]: value } : old));
		setSaved(false);
	};
	const save = async () => {
		if (!config) return;
		setError("");
		setSaved(false);
		setSaving(true);
		try {
			const result: AccessStatus = await api.put({ url: "/caddy/panel-access", data: config });
			setSaved(true);
			setStatus(result);
		} catch (e) {
			setError((e as Error).message + "；若连接已断开，请检查新入口或通过 SSH 查看容器日志。");
		} finally {
			setSaving(false);
		}
	};
	const host = !config?.host || config.host === "localhost" ? window.location.hostname : config.host;
	const urlHost = host?.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
	return (
		<div className="card mt-4">
			<div className="card-status-top bg-lime" />
			<div className="card-header">
				<h2 className="card-title mb-0">管理后台访问</h2>
			</div>
			<div className="card-body">
				<p className="text-secondary">
					仅管理面板生效，不改变业务域名与代理。修改监听地址后，请使用新入口重新登录。
				</p>
				{error && <Alert variant="danger">{error}</Alert>}
				{status?.warning && <Alert variant="warning">{status.warning}</Alert>}
				{status?.recovery && (
					<Alert variant="warning">
						正在使用本机 HTTP 救援入口。移除环境变量 CADDY_UI_RECOVERY_HTTP 后重建容器，恢复已保存的设置。
					</Alert>
				)}
				{saved && (
					<Alert variant="success">
						设置已应用。若当前入口已关闭，请打开下方新入口；更换协议需重新登录。绑定地址还需能从你的电脑路由访问。
					</Alert>
				)}
				{config && (
					<fieldset disabled={saving || status?.recovery}>
						<label className="form-label" htmlFor="panel-mode">
							访问模式
						</label>
						<select
							id="panel-mode"
							className="form-select mb-3"
							value={config.mode}
							onChange={(e) => update("mode", e.target.value)}
						>
							<option value="https">仅 HTTPS（推荐）</option>
							<option value="http">仅 HTTP</option>
							<option value="mixed">HTTP + HTTPS</option>
						</select>
						{config.mode !== "https" && (
							<div className="row mb-3">
								<div className="col-md-8">
									<label className="form-label" htmlFor="panel-http-bind">
										HTTP 绑定 IP
									</label>
									<input
										id="panel-http-bind"
										className="form-control"
										value={config.httpBind}
										onChange={(e) => update("httpBind", e.target.value)}
									/>
								</div>
								<div className="col-md-4">
									<label className="form-label" htmlFor="panel-http-port">
										HTTP 端口
									</label>
									<input
										id="panel-http-port"
										className="form-control"
										type="number"
										min={1024}
										max={65535}
										value={config.httpPort}
										onChange={(e) => update("httpPort", Number(e.target.value))}
									/>
								</div>
							</div>
						)}
						{config.mode !== "http" && (
							<>
								<div className="row mb-3">
									<div className="col-md-8">
										<label className="form-label" htmlFor="panel-https-bind">
											HTTPS 绑定 IP
										</label>
										<input
											id="panel-https-bind"
											className="form-control"
											value={config.httpsBind}
											onChange={(e) => update("httpsBind", e.target.value)}
										/>
									</div>
									<div className="col-md-4">
										<label className="form-label" htmlFor="panel-https-port">
											HTTPS 端口
										</label>
										<input
											id="panel-https-port"
											className="form-control"
											type="number"
											min={1024}
											max={65535}
											value={config.httpsPort}
											onChange={(e) => update("httpsPort", Number(e.target.value))}
										/>
									</div>
								</div>
								<label className="form-label" htmlFor="panel-host">
									HTTPS 访问域名或 IP（可选，不含协议和端口）
								</label>
								<input
									id="panel-host"
									className="form-control mb-3"
									value={config.host}
									placeholder="留空使用默认内部证书；也可单独选择已有证书"
									onChange={(e) => update("host", e.target.value)}
								/>
								<label className="form-label" htmlFor="panel-cert">
									后台证书
								</label>
								<select
									id="panel-cert"
									className="form-select mb-2"
									value={config.certificateId}
									onChange={(e) => update("certificateId", Number(e.target.value))}
								>
									<option value={0}>默认内部证书（自动续期，浏览器默认不信任）</option>
									{certificates.map((cert) => (
										<option key={cert.id} value={cert.id}>
											{cert.niceName || cert.domainNames.join(", ")} · #{cert.id}
										</option>
									))}
									{config.certificateId > 0 &&
										!certificates.some((cert) => cert.id === config.certificateId) && (
											<option value={config.certificateId}>
												证书 #{config.certificateId} 已不可用
											</option>
										)}
								</select>
								<p className="text-secondary">
									访问名称与证书独立，可留空或不匹配；浏览器仍会校验实际访问地址，不匹配时会提示证书错误。
									续期后自动重新加载；证书删除、过期或损坏时回退内部证书，不降级
									HTTP。内部 CA 位于 /config/panel/root.crt，请核实后导入信任；私钥不可分享。
								</p>
							</>
						)}
						<p className="text-secondary">
							0.0.0.0 表示所有 IPv4 接口；127.0.0.1 仅本机。在云主机 host 网络下，本机指宿主机；QNAP 独立
							IP 网络下，本机指容器。后台端口不能与其他服务冲突。
						</p>
						{config.mode !== "https" && (
							<Alert variant="warning">
								HTTP 不加密密码和会话，建议仅绑定 127.0.0.1 并通过 SSH 隧道访问。
							</Alert>
						)}
						{saved && (
							<div className="mb-3">
								{config.mode !== "https" && (
									<div>
										HTTP：
										<a
											href={`http://${urlHost}:${config.httpPort}/`}
											target="_blank"
											rel="noreferrer"
										>{`http://${urlHost}:${config.httpPort}/`}</a>
									</div>
								)}
								{config.mode !== "http" && (
									<div>
										HTTPS：
										<a
											href={`https://${urlHost}:${config.httpsPort}/`}
											target="_blank"
											rel="noreferrer"
										>{`https://${urlHost}:${config.httpsPort}/`}</a>
									</div>
								)}
							</div>
						)}
						<button type="button" className="btn btn-primary" disabled={saving} onClick={save}>
							{saving ? "应用中…" : "保存后台访问设置"}
						</button>
					</fieldset>
				)}
			</div>
		</div>
	);
}
