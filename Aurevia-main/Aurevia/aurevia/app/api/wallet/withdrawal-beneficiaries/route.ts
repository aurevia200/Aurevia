import {NextResponse} from 'next/server';
import {AccountMode,WithdrawalDestinationType} from '@prisma/client';
import {z,ZodError} from 'zod';
import {authFailureStatus,requireUser} from '@/lib/auth';
import {db} from '@/lib/db';
import {isAllowedMutationOrigin} from '@/lib/request-security';
import {rateLimit} from '@/lib/rate-limit';
import {encryptWithdrawalBeneficiary,maskWithdrawalAccountNumber} from '@/lib/withdrawal-beneficiary';

const schema=z.object({
	fullName:z.string().trim().min(2).max(120),
	bankName:z.string().trim().min(2).max(120),
	accountNumber:z.string().trim().regex(/^[A-Za-z0-9 -]{6,34}$/),
	countryCode:z.string().trim().regex(/^[A-Za-z]{2}$/).transform(value=>value.toUpperCase()),
	currency:z.string().trim().regex(/^[A-Za-z]{3}$/).transform(value=>value.toUpperCase()).default('USD'),
}).strict();

export async function GET(){
	try{
		const user=await requireUser();
		const account=await db.user.findUnique({where:{id:user.id},select:{accountMode:true,status:true}});
		if(!account||account.status!=='ACTIVE')return NextResponse.json({error:'Account is unavailable.'},{status:403});
		if(account.accountMode!==AccountMode.REAL)return NextResponse.json({beneficiaries:[]},{headers:{'Cache-Control':'private, no-store'}});
		const beneficiaries=await db.withdrawalDestination.findMany({
			where:{userId:user.id,accountMode:AccountMode.REAL,type:WithdrawalDestinationType.BANK_TRANSFER},
			orderBy:{updatedAt:'desc'},
			select:{id:true,nickname:true,countryCode:true,maskedLabel:true,updatedAt:true},
		});
		return NextResponse.json({beneficiaries},{headers:{'Cache-Control':'private, no-store'}});
	}catch(error){
		const status=authFailureStatus(error);
		if(status)return NextResponse.json({error:status===401?'Unauthorized':'Forbidden'},{status});
		console.error('Unable to load encrypted withdrawal beneficiaries.');
		return NextResponse.json({error:'Saved withdrawal beneficiaries are unavailable.'},{status:503});
	}
}

export async function POST(request:Request){
	try{
		if(!isAllowedMutationOrigin(request))return NextResponse.json({error:'Cross-origin request rejected.'},{status:403});
		const user=await requireUser();
		const account=await db.user.findUnique({where:{id:user.id},select:{accountMode:true,status:true}});
		if(!account||account.status!=='ACTIVE')return NextResponse.json({error:'Account is unavailable.'},{status:403});
		if(account.accountMode!==AccountMode.REAL)return NextResponse.json({error:'Withdrawal beneficiaries are available in REMOTE mode only.'},{status:403});
		rateLimit(`withdrawal-beneficiary:${user.id}`,10,60*60_000);
		const input=schema.parse(await request.json());
		const accountNumber=input.accountNumber.replace(/[ -]/g,'');
		if(!/^[A-Za-z0-9]{6,34}$/.test(accountNumber))return NextResponse.json({error:'Enter a valid bank account number.'},{status:400});
		const encrypted=encryptWithdrawalBeneficiary({...input,accountNumber});
		const nickname=input.fullName;
		const created=await db.$transaction(async tx=>{
			const current=await tx.user.findUnique({where:{id:user.id},select:{accountMode:true,status:true}});
			if(!current||current.status!=='ACTIVE'||current.accountMode!==AccountMode.REAL)throw new Error('ACCOUNT_MODE_CHANGED');
			const beneficiary=await tx.withdrawalDestination.create({data:{
				userId:user.id,accountMode:AccountMode.REAL,type:WithdrawalDestinationType.BANK_TRANSFER,
				nickname,countryCode:input.countryCode,maskedLabel:`${input.bankName} · ${maskWithdrawalAccountNumber(accountNumber)}`,
				...encrypted,
			},select:{id:true,nickname:true,countryCode:true,maskedLabel:true,updatedAt:true}});
			await tx.auditLog.create({data:{actorId:user.id,action:'WITHDRAWAL_BENEFICIARY_SAVED',entity:'WITHDRAWAL_DESTINATION',entityId:beneficiary.id,metadata:{countryCode:input.countryCode,currency:input.currency,bankName:input.bankName,accountNumberMasked:maskWithdrawalAccountNumber(accountNumber)}}});
			return beneficiary;
		},{isolationLevel:'Serializable'});
		return NextResponse.json({beneficiary:created},{status:201,headers:{'Cache-Control':'private, no-store'}});
	}catch(error){
		const status=authFailureStatus(error);
		if(status)return NextResponse.json({error:status===401?'Unauthorized':'Forbidden'},{status});
		if(error instanceof ZodError)return NextResponse.json({error:'Check the beneficiary name, bank, account number and country.'},{status:400});
		if(error instanceof Error&&error.message==='WITHDRAWAL_DESTINATION_ENCRYPTION_KEY_REQUIRED')return NextResponse.json({error:'Secure beneficiary storage is not configured.'},{status:503});
		if(error instanceof Error&&error.message==='RATE_LIMITED')return NextResponse.json({error:'Too many beneficiary changes. Try again later.'},{status:429});
		if(error instanceof Error&&error.message==='ACCOUNT_MODE_CHANGED')return NextResponse.json({error:'Your account mode changed. Refresh and try again.'},{status:409});
		console.error('Unable to save encrypted withdrawal beneficiary.');
		return NextResponse.json({error:'Unable to save the beneficiary.'},{status:503});
	}
}
