import {NextResponse} from 'next/server';
import {AccountMode,WithdrawalDestinationType} from '@prisma/client';
import {authFailureStatus,requireUser} from '@/lib/auth';
import {db} from '@/lib/db';
import {isAllowedMutationOrigin} from '@/lib/request-security';

export async function DELETE(request:Request,{params}:{params:Promise<{id:string}>}){
	try{
		if(!isAllowedMutationOrigin(request))return NextResponse.json({error:'Cross-origin request rejected.'},{status:403});
		const user=await requireUser();
		const {id}=await params;
		const account=await db.user.findUnique({where:{id:user.id},select:{accountMode:true,status:true}});
		if(!account||account.status!=='ACTIVE'||account.accountMode!==AccountMode.REAL)return NextResponse.json({error:'Withdrawal beneficiaries are unavailable.'},{status:403});
		const removed=await db.$transaction(async tx=>{
			const result=await tx.withdrawalDestination.deleteMany({where:{id,userId:user.id,accountMode:AccountMode.REAL,type:WithdrawalDestinationType.BANK_TRANSFER}});
			if(result.count===1)await tx.auditLog.create({data:{actorId:user.id,action:'WITHDRAWAL_BENEFICIARY_REMOVED',entity:'WITHDRAWAL_DESTINATION',entityId:id,metadata:{accountMode:AccountMode.REAL}}});
			return result;
		},{isolationLevel:'Serializable'});
		if(removed.count!==1)return NextResponse.json({error:'Saved beneficiary not found.'},{status:404});
		return NextResponse.json({ok:true},{headers:{'Cache-Control':'private, no-store'}});
	}catch(error){
		const status=authFailureStatus(error);
		if(status)return NextResponse.json({error:status===401?'Unauthorized':'Forbidden'},{status});
		console.error('Unable to remove withdrawal beneficiary.');
		return NextResponse.json({error:'Unable to remove the beneficiary.'},{status:503});
	}
}
