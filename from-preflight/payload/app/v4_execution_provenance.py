"""Offline local execution evidence. Never downloads, loads or runs a model."""
from __future__ import annotations
import hashlib,importlib.metadata,json,os,platform,re,shutil,stat
from pathlib import Path

FIELDS=frozenset({"model_id","strategy","segmentation_version","analyze_sha256","acoustic_traits_sha256","pipeline_sha256","extractor_config_sha256","model_config_sha256","model_weights_sha256","ffmpeg_sha256","runtime_versions","truncation","padding","windows","aggregation","precision","batch_policy"})
SHA=re.compile(r"[0-9a-f]{64}\Z")
SHARD=re.compile(r"(?:model|pytorch_model)-[0-9]{5}-of-[0-9]{5}\.(?:safetensors|bin)\Z")
MODEL_ID="laion/larger_clap_music_and_speech@195c3a3e68faebb3e2088b9a79e79b43ddbda76b"
EXPECTED={"analyze.py":"b3707b3b35738424ced5cbf70e33b37cf534e132e14c103fa44f65b7c443278d","acoustic_traits.py":"99e26119633a6bf5f384da186dead4c21620aeee04578a4aa2c9547160950601"}
PIPE="2f375894e3da48fa16b3df36d63951bdf8d4001d4ec5de9186b6021eadaae5d4"

class EvidenceError(RuntimeError):pass

def canonical(x):return json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")
def digest(x):return hashlib.sha256(canonical(x)).hexdigest()

def _stamp(path):
    st=path.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_size<=0:raise EvidenceError("nonregular_evidence_file")
    return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)

def _hash(raw):
    raw=Path(raw).absolute();resolved=raw.resolve(strict=True);before=_stamp(resolved)
    with resolved.open("rb") as f:
        a=os.fstat(f.fileno())
        # Windows handle and path ctime differ; compare within each channel.
        if (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns)!=before[:4]:raise EvidenceError("evidence_file_changed")
        sha=hashlib.file_digest(f,"sha256").hexdigest();b=os.fstat(f.fileno())
        if (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)!=(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns):raise EvidenceError("evidence_file_changed")
    if _stamp(resolved)!=before or raw.resolve(strict=True)!=resolved:raise EvidenceError("evidence_file_changed")
    return sha,(raw,resolved,before)

def _cached(name):
    from huggingface_hub import try_to_load_from_cache
    model,revision=MODEL_ID.split("@")
    raw=try_to_load_from_cache(model,name,revision=revision)
    if not isinstance(raw,str):return None
    p=Path(raw).absolute()
    if p.name!=name or p.parent.name!=revision or p.parent.parent.name!="snapshots" or p.parent.parent.parent.name!="models--laion--larger_clap_music_and_speech":raise EvidenceError("cache_identity_unverified")
    q=p.resolve(strict=True);repo=p.parent.parent.parent.resolve(strict=True)
    # HF normally uses snapshot symlinks to its own blobs; reject foreign links.
    if q!=p and not q.is_relative_to(repo/"blobs"):raise EvidenceError("cache_identity_unverified")
    return p

def _read_index(p):
    # Index is metadata, but never trust paths from it.
    if p.stat().st_size>8*1024**2:raise EvidenceError("weights_index_invalid")
    def pairs(xs):
        d={}
        for k,v in xs:
            if k in d:raise EvidenceError("weights_index_invalid")
            d[k]=v
        return d
    obj=json.loads(p.read_bytes(),object_pairs_hook=pairs)
    wm=obj.get("weight_map")
    if not isinstance(wm,dict) or not wm or any(not isinstance(x,str) or not SHARD.fullmatch(x) for x in wm.values()):raise EvidenceError("weights_index_invalid")
    names=sorted(set(wm.values()))
    if len(names)>128:raise EvidenceError("weights_index_invalid")
    return names

class Capture:
    def __init__(self):
        self.items=[];self.base=None;self.reason="execution_evidence_incomplete";self.weight_parts=None;self.ffmpeg_raw=None
    def add(self,path):
        value,item=_hash(path);self.items.append(item);return value
    def stable(self):
        try:return bool(self.base and self.ffmpeg_raw and shutil.which("ffmpeg") and Path(shutil.which("ffmpeg")).absolute()==self.ffmpeg_raw and all(raw.resolve(strict=True)==resolved and _stamp(resolved)==stamp for raw,resolved,stamp in self.items))
        except (OSError,ValueError,EvidenceError):return False
    def finalize(self,analyzer):
        if not self.stable():return None
        try:
            clap=analyzer.model;torch=clap.torch
            if clap.device!="cuda" or torch.backends.cuda.matmul.allow_tf32 or torch.backends.cudnn.allow_tf32:raise EvidenceError("runtime_precision_unverified")
            if torch.get_num_threads()!=1 or any(p.dtype!=torch.float32 for p in clap.model.parameters()):raise EvidenceError("runtime_precision_unverified")
            cuda=torch.version.cuda
            if not isinstance(cuda,str) or not cuda:raise EvidenceError("runtime_cuda_unverified")
            runtime={**self.base["runtime_versions"],"cuda":cuda,"torch_runtime":str(torch.__version__)}
            if not runtime["torch_runtime"]:raise EvidenceError("runtime_unverified")
            fp={**self.base,"runtime_versions":runtime}
            if set(fp)!=FIELDS:raise EvidenceError("fingerprint_invalid")
            return fp
        except (AttributeError,RuntimeError,TypeError,EvidenceError):return None

def capture(tools,pipeline_file,fingerprint):
    e=Capture()
    if fingerprint!=EXPECTED:return e
    try:
        # Everything below is already installed locally. No network/model APIs.
        analyze=e.add(Path(tools)/"analyze.py");dsp=e.add(Path(tools)/"acoustic_traits.py");pipe=e.add(pipeline_file)
        if {"analyze.py":analyze,"acoustic_traits.py":dsp}!=EXPECTED or pipe!=PIPE:raise EvidenceError("code_provenance_unverified")
        exe=shutil.which("ffmpeg")
        if not exe:raise EvidenceError("ffmpeg_evidence_missing")
        e.ffmpeg_raw=Path(exe).absolute();ffmpeg=e.add(e.ffmpeg_raw)
        config=_cached("config.json");extractor=_cached("preprocessor_config.json")
        if not config or not extractor:raise EvidenceError("model_config_missing")
        config_sha=e.add(config);extractor_sha=e.add(extractor)
        options=[(name,p) for name in ("model.safetensors","pytorch_model.bin","model.safetensors.index.json","pytorch_model.bin.index.json") if (p:=_cached(name)) is not None]
        if len(options)!=1:raise EvidenceError("model_weights_layout_ambiguous")
        name,weight=options[0]
        if name.endswith(".index.json"):
            index_sha=e.add(weight);parts=[]
            for shard in _read_index(weight):
                if not shard.endswith(".safetensors" if name.startswith("model.") else ".bin"):raise EvidenceError("weights_index_invalid")
                obj=_cached(shard)
                if obj is None:raise EvidenceError("weights_shard_missing")
                parts.append([shard,e.add(obj)])
            weights=digest(parts);e.weight_parts={"index":name,"index_sha256":index_sha,"shards":parts}
        else:
            weights=e.add(weight);e.weight_parts={"file":name,"sha256":weights}
        runtime={"python":platform.python_version()}
        for name in ("torch","numpy","transformers","huggingface_hub","safetensors"):
            runtime[name]=importlib.metadata.version(name)
        if not all(isinstance(v,str) and v for v in runtime.values()):raise EvidenceError("runtime_unverified")
        e.base={"model_id":MODEL_ID,"strategy":"A","segmentation_version":1,"analyze_sha256":analyze,"acoustic_traits_sha256":dsp,"pipeline_sha256":pipe,
                "extractor_config_sha256":extractor_sha,"model_config_sha256":config_sha,"model_weights_sha256":weights,"ffmpeg_sha256":ffmpeg,"runtime_versions":runtime,
                "truncation":"rand_trunc","padding":"pad","windows":"48k_mono_A_10s_start_middle_end_1_to_3","aggregation":"float64_l2_each_mean_l2_float32le",
                "precision":"fp32_tf32_disabled","batch_policy":"cross_track_windows_separate_per_track_aggregation"}
        if not e.stable():raise EvidenceError("evidence_file_changed")
        e.reason=None
        return e
    except (OSError,ValueError,TypeError,KeyError,AttributeError,ImportError,RuntimeError) as exc:
        # Do not log paths, package exceptions or cache credentials. Incomplete
        # evidence cannot qualify a Wave import but does not erase a good result.
        e.base=None;e.reason=str(exc) if isinstance(exc,EvidenceError) and re.fullmatch(r"[a-z0-9_]{1,64}",str(exc)) else "execution_evidence_incomplete";e.weight_parts=None
        return e
