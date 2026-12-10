using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

// Validate one UTF-8 object without round-tripping message data or numeric literals.
internal sealed class ModelJson {
    static readonly Regex Scalar = new Regex(
        @"\G(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)",
        RegexOptions.CultureInvariant);
    readonly string text;
    readonly string model;
    int pos;
    bool seenModel;
    ModelJson(byte[] data,string id) {
        text=new UTF8Encoding(false,true).GetString(data);
        model=id;
    }
    internal static void Validate(byte[] data,string id) {
        var p=new ModelJson(data,id);
        p.Object(0); p.Space();
        if (p.pos!=p.text.Length || !p.seenModel) throw Invalid();
    }
    static InvalidDataException Invalid() { return new InvalidDataException("Invalid model request"); }
    void Space() { while(pos<text.Length && " \t\r\n".IndexOf(text[pos])>=0) pos++; }
    bool Take(char c) {
        Space();
        if(pos==text.Length || text[pos]!=c) return false;
        pos++; return true;
    }
    string StringValue(bool decode) {
        Space(); int start=pos;
        if(!Take('"')) throw Invalid();
        while(pos<text.Length) {
            char c=text[pos++];
            if(c=='"') {
                if(!decode) return null;
                return new JavaScriptSerializer {MaxJsonLength=text.Length}.Deserialize<string>(text.Substring(start,pos-start));
            }
            if(c<' ') throw Invalid();
            if(c!='\\') continue;
            if(pos==text.Length) throw Invalid();
            char e=text[pos++];
            if(e=='u') {
                for(int i=0;i<4;i++) if(pos==text.Length || !Uri.IsHexDigit(text[pos++])) throw Invalid();
            } else if("\"\\/bfnrt".IndexOf(e)<0) throw Invalid();
        }
        throw Invalid();
    }
    void Object(int depth) {
        if(!Take('{')) throw Invalid();
        if(Take('}')) return;
        do {
            string name=StringValue(depth==0);
            if(!Take(':')) throw Invalid();
            if(depth==0 && String.Equals(name,"model",StringComparison.OrdinalIgnoreCase)) {
                if(seenModel || name!="model" || StringValue(true)!=model) throw Invalid();
                seenModel=true;
            } else Value(depth+1);
        } while(Take(','));
        if(!Take('}')) throw Invalid();
    }
    void Value(int depth) {
        Space();
        if(depth>256 || pos==text.Length) throw Invalid();
        switch(text[pos]) {
            case '{': Object(depth); return;
            case '"': StringValue(false); return;
            case '[':
                pos++;
                if(Take(']')) return;
                do { Value(depth+1); } while(Take(','));
                if(!Take(']')) throw Invalid();
                return;
            default:
                var m=Scalar.Match(text,pos);
                if(!m.Success) throw Invalid();
                pos+=m.Length; return;
        }
    }
}
